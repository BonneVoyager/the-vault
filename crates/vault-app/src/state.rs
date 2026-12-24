//! The single `AppState` entity (specs/05-ui.md §3).
//!
//! Slow work (opening, KDF calibration, unlocking) runs on gpui's background executor.
//! The `SyncedVault` is moved into that task and handed back, so the main thread never
//! blocks on Argon2. Two counters guard against results that arrive after the user moved
//! on: `epoch` changes whenever the open vault changes (switch, close) and `lock_gen`
//! whenever the vault locks. A stale unlock result is re-locked or dropped, never shown.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel::Receiver;
use gpui::{Context, SharedString, Task};
use vault_core::Uuid;
use vault_sync::{SyncEvent, SyncedVault};

use crate::biometric::{self, Biometrics};
use crate::clipboard::Clipboard;
#[cfg(not(test))]
use crate::clipboard::SystemPasteboard;
use crate::clock::{Clock, IdleClock, Stamp};
use crate::listing::{Counts, Listing};
use crate::{cloud, persist};

mod attachments;
mod audit_run;
mod background;
mod backups;
mod bounded_text;
mod confirm;
mod deleted_edit;
pub mod diagnostics;
mod edit;
mod freshness;
mod frozen;
mod generator;
mod icon_images;
mod key_mismatch;
mod lifecycle;
mod local;
mod local_backups;
mod locking;
mod open;
mod package_repair;
mod prefs;
mod qr;
mod rotation;
mod save_blocked;
mod security;
mod session;
mod settings;
mod sync;
mod toast;
mod touch_id;
mod touch_seal;
mod transfer;
mod trash;
mod unlock;
mod unlock_restore;
mod viewer;
#[cfg(test)]
pub(crate) use transfer::with_import_cap;
#[cfg(test)]
pub(crate) use viewer::copy_too_large_message;
pub use viewer::{COPIED_WITHOUT_ATTACHMENTS, COPY_FAILED, COPY_FROM_LATER_KEY, copied_message};

#[cfg(test)]
pub(crate) use attachments::fake::FakeStore;
pub use attachments::{
    AttachmentStore, AttachmentsUi, PreviewContent, PreviewKind, preview_kind, state_label,
};
pub use backups::{BACKUPS_TRUNCATED, RESTORE_CONFIRM, RestorePrompt};
#[cfg(test)]
pub use backups::{REPAIR_FIRST, RESTORE_REPLACED};
pub use bounded_text::{disk_name, error_text};
pub use confirm::CONFIRM_GUARD;
pub use deleted_edit::DeletedElsewhere;
pub use edit::{ADDABLE_KINDS, EditBuffer, HistoryRemoval, Navigation, kind_name};
pub use freshness::STALE_STRIP;
pub use generator::{
    CharClass, GenTab, Generator, GeneratorTarget, LENGTH_RANGE, SEPARATORS, WORDS_RANGE,
};
pub use icon_images::IconImages;
#[cfg(test)]
pub use key_mismatch::{KEY_OFFER, KEY_OFFER_KEEPS_KEY, LockNotice, LockNoticeMark};
use lifecycle::ClipboardDeadline;
#[cfg(test)]
pub use local::LocalTag;
use local::local_of;
pub use local::{
    LocalSession, PasswordChangedMark, StaleMark, Tagged, USE_OLD_FILE, USE_THIS_VAULT,
    USE_THIS_VAULT_PROMPT,
};
pub use locking::SAVING_BEFORE_LOCK;
#[cfg(test)]
use locking::lock_toast;
pub(crate) use locking::{KeysAtLock, VaultLock, lock_vault};
#[cfg(test)]
pub use locking::{LOCK_KEPT, LOCK_LOST, LOCK_SAVE_QUIET};
pub use open::LEGACY_LAYOUT;
#[cfg(test)]
pub use open::{DAMAGED, NOT_A_PACKAGE, damaged_entry_message};
#[cfg(test)]
pub use package_repair::NOTHING_TO_REPAIR;
pub use package_repair::{OpenRepair, REPAIRED_NO_VAULT};
pub use prefs::{LoginRow, dock_icon_shown_now, set_dock_icon};
pub use qr::QrScanner;
pub use rotation::{KeyReplacement, REPLACE_KEY_HINT, REPLACE_KEY_LABEL, ROTATE_HINT};
#[cfg(test)]
pub use rotation::{enter_final_for_tests, rotation_control_for_tests};
#[cfg(test)]
pub use save_blocked::FOLDER_MOVED;
#[cfg(test)]
pub use security::{FILE_CHANGED_SINCE_VERIFIED, KDF_CHANGED};
pub use security::{SECURITY_TAB, SecurityForm, SecurityUi};
#[cfg(test)]
pub(crate) use session::HISTORY_HASHES;
#[cfg(test)]
pub(crate) use session::field_cache_test;
pub use session::{
    COPIED_TTL, CopyTarget, FocusTarget, HistoryKey, NotePrep, PreparedNote, cached_note,
    cached_totp, history_rev, parse_totp,
};
#[cfg(test)]
pub use settings::SETTINGS_RESET;
pub use settings::{Appearance, FreshnessSeen, KdfSeen, Settings, TextSize};
#[cfg(test)]
pub use sync::PASSWORD_CHANGED_ELSEWHERE;
pub use sync::{SYNC_TAB, SyncUi, TRANSFER_TAB};
#[cfg(test)]
pub(crate) use toast::toast_ttl;
pub use toast::{Toast, ToastPlace};
pub use touch_id::{TouchAuto, TouchDenied, TouchIdPolicy, TouchUi};
pub use transfer::{export_cloud_hint, write_private};
pub use trash::{DELETE_RECOVERABLE, NO_DELETED_ITEMS, PURGE_CONFIRM, TRASH_INFO, expiry_text};
pub(crate) use unlock::UnlockFinish;
#[cfg(test)]
use unlock::newer_version;
pub use unlock::{MIN_UNLOCK_HOLD, UNLOCK_CROSSFADE, UnlockBlocked};
#[cfg(test)]
pub use unlock::{NEWER_VERSION, OLDER_VERSION, WEAK_KDF};
pub use unlock_restore::{
    BACKUP_PASSWORD, CHOOSE_BACKUP, REPLACE_BUTTON, REPLACE_CONFIRM, REPLACING_BUTTON,
    RESTORE_LINK, UnlockRestore, UnlockRestoreStep,
};

/// Target duration of one KDF derivation on this Mac (01 §6).
const KDF_TARGET: Duration = Duration::from_millis(500);

/// Whether the world moved on while a background task ran (see `AppState::run_bg`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Fresh,
    /// The vault was locked meanwhile: install the result locked.
    Locked,
    /// The vault was closed or switched meanwhile: discard the result.
    Closed,
}

/// Which top-level screen the window shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Screen {
    Choose,
    Unlock,
    Main,
}

/// Background work in flight; the UI shows a spinner and refuses new requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Busy {
    Opening,
    /// KDF calibration plus the first write of a new vault.
    Calibrating,
    Unlocking,
    /// Re-entering the password after the vault was re-keyed on another device.
    Reverifying,
    /// Restoring a backup (unlocks it with Argon2).
    Restoring,
    /// Settings ▸ Security operations (each derives a key with Argon2, then saves).
    ChangingPassword,
    Recalibrating,
    RotatingKey,
    /// Touch ID prompt and `unlock_with_kek`.
    TouchUnlocking,
    EnablingTouchId,
    DisablingTouchId,
    /// "Use this vault on this Mac": the password check against the open vault (L-39).
    UsingThisVault,
    /// Sealing dropped or picked files into the selected item.
    Attaching,
    /// Decrypting an attachment whose blob first has to download.
    ReadingAttachment,
    /// Reading and parsing a CSV or 1PUX file to import.
    Importing,
    /// Writing a CSV export (finding 31); the vault stays on the main thread.
    Exporting,
    /// Moving a broken `.lock` or `vault.bin` aside before opening (L-33).
    RepairingPackage,
    /// The lock's save and `SyncedVault::lock`, off the main thread (security review
    /// 2026-12-04 L-55): the screen is already locked.
    Locking,
}

impl Busy {
    /// A password or Touch ID unlock, held for at least `AppState::unlock_hold`.
    fn is_unlock(self) -> bool {
        matches!(self, Self::Unlocking | Self::TouchUnlocking)
    }

    /// The unlocked vault is inside the task: sync events must wait for it. An unlock
    /// counts (security review 2026-12-22 L-64): the events its thread raised wait for its
    /// finish, so they are handled unlocked and not by a tick that falls in its hold.
    pub fn holds_unlocked_vault(self) -> bool {
        matches!(
            self,
            Self::Unlocking
                | Self::TouchUnlocking
                | Self::Reverifying
                | Self::Restoring
                | Self::ChangingPassword
                | Self::Recalibrating
                | Self::RotatingKey
                | Self::EnablingTouchId
                | Self::DisablingTouchId
                | Self::UsingThisVault
                | Self::Attaching
                | Self::ReadingAttachment
                | Self::Locking
        )
    }
}

/// Which step the choose-vault screen should show (File ▸ New Vault vs ⌘O).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChooseIntent {
    Home,
    Create,
    /// ⌘O while the choose screen is already showing in the open main window and idle:
    /// its Home step opens the file panel, its Create step goes back to Home (05 §2.1).
    OpenFile,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Filter {
    #[default]
    All,
    Favorites,
    /// Trashed items that can still be recovered (05 §2.3 "Recently Deleted").
    RecentlyDeleted,
    Tag(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Sort {
    #[default]
    Alphabetical,
    RecentlyModified,
    /// Newest `created_at` first; items without one use `modified_at`.
    RecentlyCreated,
}

#[derive(Debug, Clone, Default)]
pub enum Mode {
    #[default]
    View,
    Edit(EditBuffer),
    New(crate::templates::Template, EditBuffer),
}

/// What a stored history revision is valid for: `(AppState::history_gen(), item id)`.
type HistoryRevKey = ((u64, bool), Uuid);

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SyncStatus {
    #[default]
    Idle,
    Error(SharedString),
}

pub struct AppState {
    /// `None` = no vault chosen (or it is inside a background task, see `busy`).
    pub vault: Option<SyncedVault>,
    pub locked: bool,
    pub selection: Option<Uuid>,
    pub filter: Filter,
    pub query: String,
    pub sort: Sort,
    pub mode: Mode,
    pub toast: Option<Toast>,
    pub sync_status: SyncStatus,
    pub settings: Settings,
    /// Time since the last user input known to us (in-app, or system-wide from the
    /// tick), sleep included (L-13).
    pub(crate) idle: IdleClock,
    /// Monotonic and wall clocks; tests shift the wall clock to simulate sleep.
    pub(crate) clock: Clock,
    /// The previous auto-lock tick: a wall-clock jump since then means the Mac slept.
    last_tick: Stamp,
    pub recent_vaults: Vec<PathBuf>,
    /// Recent entries that are plain files: the pre-package single-file layout, which
    /// cannot be opened (03 §1). Listed but not openable.
    pub legacy_recents: HashSet<PathBuf>,

    /// Derived from vault + query + filter + sort by `refresh`; never per frame.
    pub listing: Listing,
    /// The password audit's score cache and background runs (finding 11).
    audit: audit_run::AuditRun,
    pub counts: Counts,
    /// Bumped whenever `listing` is recomputed, so views know to reset their list state.
    pub listing_version: u64,
    /// Field ids of the selected item whose values are revealed.
    pub revealed: HashSet<Uuid>,
    /// History entries of the selected item whose values are revealed (cleared with
    /// `revealed`, and when the history disclosure closes).
    pub revealed_history: HashSet<HistoryKey>,
    /// ⌥ alone is held in the main window (05 §2.3 "Hold ⌥ to reveal"): the read-mode
    /// detail shows every masked value. Transient; cleared on lock, selection change and
    /// window deactivation so a missed key-up cannot leave secrets on screen.
    pub option_reveal: bool,
    /// Password history disclosure of the selected item.
    pub history_open: bool,
    /// Bumped on every sidebar toggle; keys its slide. Visibility itself is
    /// `settings.sidebar_hidden`, see [`AppState::sidebar_visible`].
    pub sidebar_toggles: usize,
    pub tags_open: bool,
    /// Focus move requested by a global action; the main screen applies and clears it.
    pub focus_request: Option<FocusTarget>,
    /// Set when the state cleared `query` itself; the main screen empties the search field.
    pub clear_search: bool,
    /// Bumped whenever an edit or new-item session starts; the editor rebuilds its inputs.
    pub edit_session: u64,
    /// Inline "Discard changes?" prompt and the navigation waiting behind it.
    pub discard_prompt: Option<Navigation>,
    /// Inline "Delete '<title>'?" confirm for this item.
    pub delete_confirm: Option<Uuid>,
    /// Open Templates menu (⌘N) with the title to pre-fill ("Create '<query>'").
    pub template_picker: Option<String>,
    /// Open Sort menu in the list header.
    pub sort_menu_open: bool,
    /// Open Add field menu in the editor; closed when the edit ends.
    pub add_field_menu_open: bool,
    /// Open field icon picker in the editor: the field's row key and the keyboard
    /// cursor. Closed when the edit ends or its row goes; read via
    /// [`AppState::field_icon_picker`].
    field_icon_picker: Option<(u64, crate::icon::PickerCursor)>,
    /// The open icon picker's search (item or field picker; reset when either opens or
    /// closes). Never persisted.
    pub icon_search: crate::icon::PickerSearch,
    pub generator: Generator,
    /// Open generator popover, if any.
    pub generator_target: Option<GeneratorTarget>,
    /// Settings sheet requested open; the root view opens and closes the dialog.
    pub settings_open: bool,
    /// Help sheet requested open (05 §2.5); replaces Settings, any screen.
    pub help_open: bool,
    /// Selected settings tab; File ▸ Export… and restore jump to theirs.
    pub settings_tab: usize,
    /// Banners, key-mismatch prompt, backups list, restore and export confirms.
    pub sync: SyncUi,
    /// Settings ▸ Security forms and the KDF timing.
    pub security: SecurityUi,
    pub touch: TouchUi,
    /// Header vault id of the open vault (known while locked).
    pub vault_id: Option<Uuid>,
    /// Tag and key epoch of the vault the latest unlock of this open vault opened (L-39,
    /// `local.rs`); kept across a lock, so a password unlock after a key change elsewhere
    /// can re-claim this session's entries. Dropped with the vault.
    local: Option<LocalSession>,
    /// Set by a master-password unlock or create; cleared on lock. Touch ID can be
    /// turned on only while set (04 §2 policy).
    pub unlocked_with_password_at: Option<Instant>,
    /// When this Mac last booted; read once (it cannot change while we run).
    pub boot_time: SystemTime,
    biometrics: Arc<dyn Biometrics>,
    /// Login item status; `None` when not running from an app bundle.
    pub login_item: Option<vault_macos::LoginItemStatus>,
    /// This run uses an unpersisted device id (`vault_macos::device_id_is_temporary`),
    /// read once at app start (it cannot change within a process); tests set it directly.
    /// Settings ▸ Sync & Backup and Copy diagnostics say so (owner decision 2026-12-12).
    pub device_id_temporary: bool,
    /// The last "Copy to current vault" was refused by the size check: the refusal text, for
    /// the backup window's own feedback. Reset at every copy.
    pub copy_too_large: Option<String>,
    /// A vault was created this session: show the tips card until dismissed.
    pub show_onboarding: bool,
    qr: Arc<dyn QrScanner>,
    /// A QR image scan is waiting for its result (at most [`qr::SCAN_DEADLINE`]); the
    /// "Scan QR from image…" button is busy meanwhile.
    pub qr_scanning: bool,
    /// The current scan's number: a result or deadline of an older scan is discarded.
    qr_scan_gen: u64,
    /// Set while a decode runs on the background executor, cleared by that task itself
    /// when it returns, also after its scan was abandoned (security review 2026-11-28
    /// L-35): at most one decode is ever in flight.
    qr_decoding: Arc<std::sync::atomic::AtomicBool>,
    /// Tests: the next decode waits for this before it runs (a decode still in flight).
    #[cfg(test)]
    pub(crate) qr_gate: Option<futures::channel::oneshot::Receiver<()>>,
    /// Tests: `(locked, clipboard clear pending)` as each sync poll started (the tick
    /// polls after deciding the lock and the clipboard clear).
    #[cfg(test)]
    pub(crate) poll_log: Vec<(bool, bool)>,
    /// Open read-only backup viewer windows; `lock` closes them (they hold decrypted data).
    pub backup_windows: Vec<gpui::AnyWindowHandle>,
    /// Open item windows and the item each is pinned to (specs/05-ui.md §2.3); `lock`, and
    /// so a vault switch, closes them.
    pub item_windows: Vec<(Uuid, gpui::AnyWindowHandle)>,
    /// Detail ▸ Attachments: pending adds, preview, confirms.
    pub attachments: AttachmentsUi,
    /// Decoded custom image icons and pending icon reference removals.
    pub icon_images: IconImages,
    attach_store: Arc<dyn AttachmentStore>,

    pub screen: Screen,
    pub busy: Option<Busy>,
    /// The lock's save ([`Busy::Locking`]) has run longer than `locking::LOCK_SAVE_QUIET`: the
    /// unlock card shows [`SAVING_BEFORE_LOCK`].
    pub lock_saving_slow: bool,
    /// The locks' background saves while they run, a closed vault's included (quit finishes
    /// them: `locking.rs`, `background.rs`).
    lock_tasks: Vec<locking::LockTask>,
    /// What the windows show while the vault is inside a background task (`frozen.rs`).
    frozen: Option<frozen::Frozen>,
    /// Pending request for the choose screen; the root view hands it over and clears it.
    /// Set even when the choose screen is already showing.
    pub choose_request: Option<ChooseIntent>,
    /// Path of the current vault; stays set while the vault is inside an unlock task.
    pub vault_path: Option<PathBuf>,
    /// Inline error for the current screen (wrong password, unreadable file, ...).
    pub error: Option<SharedString>,
    /// Bumped on every wrong password; keys the shake animation. Reset by `lock` and on
    /// unlock: gpui forgets an animation's progress while its element is off-screen, so a
    /// non-zero count would replay the shake whenever the unlock screen reappears.
    pub unlock_failures: u32,
    /// Set when this build cannot unlock the vault at all; cleared by `close_vault`.
    pub unlock_blocked: Option<UnlockBlocked>,
    /// The unlock card's "Restore from a backup…" flow (L-47, `unlock_restore.rs`).
    pub unlock_restore: Option<UnlockRestore>,
    /// The backups that flow offers, listed after a failed password attempt; empty: no
    /// link. Cleared by an unlock and by `close_vault`.
    unlock_restore_backups: Vec<vault_sync::BackupInfo>,
    /// The choose card's "Repair" for a package `open` refused over a broken `.lock` or
    /// `vault.bin` (L-33); shown while `error` is its message. Cleared by `close_vault`.
    pub open_repair: Option<OpenRepair>,
    /// Bumped on every unlock; keys the locked→unlocked crossfade.
    pub unlock_count: u32,
    /// macOS "Reduce motion": skip the unlock crossfade, the shake and the TOTP pulse.
    /// Refreshed by the 1 s tick.
    pub reduce_motion: bool,
    /// The successful-unlock finish in progress; cleared by `lock`.
    pub(crate) unlock_finish: Option<UnlockFinish>,

    device_id: Uuid,
    sync_events: Option<Receiver<SyncEvent>>,
    epoch: u64,
    lock_gen: u64,
    /// Every lock trigger (⌘L, idle, sleep, screen lock, user switch, window close, quit),
    /// counted before any early return: also while already locked or while a lock's task
    /// runs. The unlock screen clears its typed passwords on each (findings 30/41).
    lock_requests: u64,
    /// Bumped by every `vault_changed` (the vault's contents may differ): derived data
    /// keyed on the contents (the editor's reuse and strength rows) refreshes on it, not
    /// on the identity of `listing.issues`, which each background audit run replaces.
    content_version: u64,
    /// See [`AppState::history_gen`] (finding 43).
    history_gen: u64,
    /// The shown item's history revision under `(history_gen, item id)`.
    shown_history_rev: std::cell::Cell<Option<(HistoryRevKey, u64)>>,
    /// [`MIN_UNLOCK_HOLD`] in the app. Zero in tests unless a test opts in: gpui's
    /// `run_until_parked` does not fire timers, and most tests unlock that way.
    pub(crate) unlock_hold: Duration,
    /// When the last inline destructive confirm appeared (fake clock in tests), and how
    /// long its confirm button ignores activation: [`CONFIRM_GUARD`] in the app, zero in
    /// tests unless one opts in (I-21, see `confirm.rs`).
    confirm_armed_at: Option<Instant>,
    pub(crate) confirm_guard: Duration,
    /// Redraws when the guard ends, so the confirm button turns red without input.
    confirm_redraw: Option<Task<()>>,
    /// Tests: fake-clock time every background task takes before its work runs.
    #[cfg(test)]
    pub(crate) fake_work_time: Duration,
    /// Tests: the lock's save and `SyncedVault::lock` run inline, in the trigger's turn, as
    /// before L-55 (the same work and finish as the background task; most tests read the
    /// locked state right after `lock`). The L-55 tests turn it off.
    #[cfg(test)]
    pub(crate) lock_inline_for_tests: bool,
    /// Runs where quit starts waiting for background work (tests of what is already
    /// settled by then, finding 56).
    #[cfg(test)]
    pub(crate) on_quit_wait: Option<Box<dyn FnMut()>>,
    /// False in tests so they never touch the user's recent.json or settings.json.
    persist_recent: bool,
    /// This Mac's support folder, which holds the local backups root
    /// ([`local_backups::BACKUPS`]) and the Unsaved folder of earlier builds; `None` when
    /// `persist_recent` is off (tests get a temporary one).
    local_dir: Option<PathBuf>,
    /// Where settings.json is written ([`Self::write_settings`]): the support folder, or
    /// `None` when `persist_recent` is off (a test may set a temporary one).
    settings_dir: Option<PathBuf>,
    /// Tests: the folder behind `local_dir`, removed with the state.
    #[cfg(test)]
    _local_tmp: tempfile::TempDir,
    clipboard: Clipboard,
    clipboard_clear: Option<Task<()>>,
    /// When the last copy must be cleared, checked on every tick and input, so a deadline
    /// that passed during sleep clears at once on wake (L-13). The timer above stays for
    /// on-time clears while awake.
    clipboard_deadline: Option<ClipboardDeadline>,
    /// Debounced autosave (03 §8); replacing it cancels the pending save.
    autosave: Option<Task<()>>,
    /// True from `schedule_autosave` until that save runs.
    autosave_pending: bool,
    /// Every `run_bg` task until its completion has run, a closed vault's included (quit
    /// finishes them: `background.rs`).
    background: Vec<background::Pending>,
    /// Ids for `background` and `lock_tasks`.
    task_ids: u64,
    /// Set by `take_vault` for the `run_bg` call that follows it: the vault taken was
    /// unlocked and had unsaved edits (quit waits for that task without a limit, L-72).
    takes_unsaved: bool,
    toast_dismiss: Option<Task<()>>,
    /// `set_toast` appended to a kept toast and restarted its clock: `toast_at` schedules
    /// the new dismissal.
    toast_restarted: bool,
    /// The window toast was set while no main window was up: its clock has not started
    /// (05 §3 "Toasts without a window"). The next main window releases it.
    toast_held: bool,
    /// A toast for the next unlock of this vault: the result of a key replacement that
    /// ended while the vault was locked (`rotation.rs`). Dropped with the vault.
    pending_unlock_toast: Option<Toast>,
    /// settings.json could not be read at launch and was reset (scan 2026-12-04 C): the
    /// rollback anchors and flags are gone, so the session says so once, unlocked, when no
    /// other toast is up ([`SETTINGS_RESET`](settings::SETTINGS_RESET)). Cleared once shown.
    settings_reset_notice: bool,
    /// The toast up is that held key-replacement result, released by the unlock now
    /// finishing: the unlock's own later toasts do not replace it (danger ones are
    /// appended, others dropped). Cleared at the end of that unlock and on lock.
    protect_toast: bool,
}

impl AppState {
    pub fn new(device_id: Uuid, recent_vaults: Vec<PathBuf>, persist_recent: bool) -> Self {
        // Tests get a private support folder each, so backups work as in the app.
        #[cfg(test)]
        let local_tmp = tempfile::tempdir().expect("test support folder");
        #[cfg(test)]
        let test_local = Some(local_tmp.path().to_owned());
        #[cfg(not(test))]
        let test_local = None;
        Self {
            vault: None,
            locked: true,
            selection: None,
            filter: Filter::default(),
            query: String::new(),
            sort: Sort::default(),
            mode: Mode::default(),
            toast: None,
            sync_status: SyncStatus::default(),
            settings: Settings::default(),
            idle: IdleClock::new(Clock::default().now()),
            clock: Clock::default(),
            last_tick: Clock::default().now(),
            legacy_recents: legacy_files(&recent_vaults),
            recent_vaults,
            listing: Listing::default(),
            audit: audit_run::AuditRun::default(),
            counts: Counts::default(),
            listing_version: 0,
            revealed: HashSet::new(),
            revealed_history: HashSet::new(),
            option_reveal: false,
            history_open: false,
            sidebar_toggles: 0,
            tags_open: true,
            focus_request: None,
            clear_search: false,
            edit_session: 0,
            discard_prompt: None,
            delete_confirm: None,
            template_picker: None,
            sort_menu_open: false,
            add_field_menu_open: false,
            field_icon_picker: None,
            icon_search: Default::default(),
            generator: Generator::default(),
            generator_target: None,
            settings_open: false,
            help_open: false,
            settings_tab: 0,
            sync: SyncUi::default(),
            security: SecurityUi::default(),
            touch: TouchUi::default(),
            vault_id: None,
            local: None,
            unlocked_with_password_at: None,
            boot_time: vault_macos::boot_time(),
            login_item: None,
            device_id_temporary: false,
            copy_too_large: None,
            show_onboarding: false,
            #[cfg(not(test))]
            qr: qr::image_scanner(),
            #[cfg(test)]
            qr: qr::fake::FakeScanner::returning(Ok(Vec::new())),
            qr_scanning: false,
            qr_scan_gen: 0,
            qr_decoding: Arc::default(),
            #[cfg(test)]
            qr_gate: None,
            #[cfg(test)]
            poll_log: Vec::new(),
            backup_windows: Vec::new(),
            item_windows: Vec::new(),
            attachments: AttachmentsUi::default(),
            icon_images: IconImages::default(),
            #[cfg(not(test))]
            attach_store: attachments::sync_store(),
            #[cfg(test)]
            attach_store: attachments::fake::FakeStore::new(),
            // Tests never reach the real Keychain or Touch ID sheet.
            #[cfg(not(test))]
            biometrics: biometric::system(),
            #[cfg(test)]
            biometrics: biometric::fake::FakeBiometrics::new(),
            screen: Screen::Choose,
            busy: None,
            lock_saving_slow: false,
            lock_tasks: Vec::new(),
            frozen: None,
            choose_request: None,
            vault_path: None,
            error: None,
            unlock_failures: 0,
            unlock_blocked: None,
            unlock_restore: None,
            unlock_restore_backups: Vec::new(),
            open_repair: None,
            unlock_count: 0,
            reduce_motion: false,
            unlock_finish: None,
            device_id,
            sync_events: None,
            epoch: 0,
            unlock_hold: if cfg!(test) {
                Duration::ZERO
            } else {
                MIN_UNLOCK_HOLD
            },
            confirm_armed_at: None,
            confirm_redraw: None,
            confirm_guard: if cfg!(test) {
                Duration::ZERO
            } else {
                CONFIRM_GUARD
            },
            #[cfg(test)]
            fake_work_time: Duration::ZERO,
            #[cfg(test)]
            lock_inline_for_tests: true,
            #[cfg(test)]
            on_quit_wait: None,
            lock_gen: 0,
            lock_requests: 0,
            content_version: 0,
            history_gen: 0,
            shown_history_rev: std::cell::Cell::new(None),
            local_dir: persist_recent
                .then(persist::support_dir)
                .flatten()
                .or(test_local),
            settings_dir: persist_recent.then(persist::support_dir).flatten(),
            #[cfg(test)]
            _local_tmp: local_tmp,
            persist_recent,
            // Tests never touch the real pasteboard.
            // The owned change count also goes to clipboard.json (scan 2026-12-05, 55).
            #[cfg(not(test))]
            clipboard: Clipboard::new(Box::new(SystemPasteboard)).with_mark(
                persist_recent
                    .then(persist::support_dir)
                    .flatten()
                    .map(|dir| crate::clipboard::ClipboardMark::in_support_dir(&dir)),
            ),
            #[cfg(test)]
            clipboard: Clipboard::new(Box::new(crate::clipboard::fake::FakePasteboard::default())),
            clipboard_clear: None,
            clipboard_deadline: None,
            autosave: None,
            autosave_pending: false,
            background: Vec::new(),
            task_ids: 0,
            takes_unsaved: false,
            toast_dismiss: None,
            toast_restarted: false,
            toast_held: false,
            pending_unlock_toast: None,
            settings_reset_notice: false,
            protect_toast: false,
        }
    }

    /// ⌘, and the app menu's "Settings…" item (the sidebar has no Settings row).
    /// Always notifies on open, so the root re-checks the dialog even if the flag is stale.
    /// Opening is a no-op unless a vault is unlocked ([`Self::main_active`]): Settings is
    /// unreachable from the Choose and Unlock screens.
    pub fn open_settings(&mut self, open: bool, cx: &mut Context<Self>) {
        if open && !self.main_active() {
            return;
        }
        // The sheet stays up while a key replacement runs (05 §2.5); the notify makes the
        // root reopen it should the dialog have closed itself. Lock closes it directly.
        if !open && self.key_replacing() {
            cx.notify();
            return;
        }
        if open {
            self.help_open = false;
        }
        // Reopening never finds a confirm still armed (I-21), also after the paths that
        // close the sheet without coming through here.
        if open && !self.settings_open {
            self.sync.delete_confirm = None;
            self.sync.restore = None;
            self.refresh_backups();
            self.refresh_touch();
            self.refresh_login_item();
        }
        if !open {
            self.sync.delete_confirm = None;
            self.sync.restore = None;
            self.sync.export_confirm = false;
            self.reset_security_forms();
        }
        if open || self.settings_open {
            self.settings_open = open;
            cx.notify();
        }
    }

    /// Help ▸ Vault Help / ⌘? (05 §2.5): opening replaces an open Settings sheet.
    pub fn open_help(&mut self, open: bool, cx: &mut Context<Self>) {
        // Help would replace the Settings sheet, which stays up during a key replacement.
        if open && self.key_replacing() {
            return;
        }
        if open {
            self.open_settings(false, cx);
        }
        // Always notifies on open, so the root re-checks the dialog (as Settings).
        if open || self.help_open {
            self.help_open = open;
            cx.notify();
        }
    }

    pub fn vault_name(&self) -> String {
        self.vault_path
            .as_deref()
            .map(persist::vault_name)
            .unwrap_or_default()
    }

    /// This Mac's device id (stamped on every edit).
    pub fn device_id(&self) -> Uuid {
        self.device_id
    }

    /// Tests: the support folder holding the local backups root, applied to the open vault
    /// too.
    #[cfg(test)]
    pub fn set_local_dir(&mut self, dir: PathBuf) {
        self.local_dir = Some(dir);
        self.apply_backups_root();
    }

    #[cfg(test)]
    pub fn set_qr_scanner(&mut self, scanner: Arc<dyn QrScanner>) {
        self.qr = scanner;
    }

    #[cfg(test)]
    pub fn set_biometrics(&mut self, bio: Arc<dyn Biometrics>) {
        self.biometrics = bio;
        self.refresh_touch();
    }

    /// Installs an already unlocked vault and shows the main screen (render tests).
    #[cfg(test)]
    pub fn install_unlocked_for_tests(&mut self, vault: SyncedVault) {
        // A vault given a backups root by [`test_backups_root`] keeps it.
        if let Some(local) = vault
            .backups_vault_dir()
            .and_then(|d| Some(d.parent()?.parent()?.to_owned()))
        {
            self.local_dir = Some(local);
        }
        self.install(vault, false);
        self.unlocked();
    }

    #[cfg(test)]
    pub fn item_count(&self) -> usize {
        self.vault
            .as_ref()
            .and_then(SyncedVault::vault)
            .map_or(0, |v| v.items().count())
    }

    /// Runs `work` on the background executor, then `finish` on the main thread.
    ///
    /// The single place that decides whether a result is stale: `finish` learns whether
    /// the vault was closed (`epoch` changed) or locked (`lock_gen` changed) meanwhile.
    /// `busy` is cleared unless the vault was closed, since a later request may own it.
    /// Unlocks finish no earlier than [`MIN_UNLOCK_HOLD`] after they started; staleness is
    /// judged after that wait, so a lock or switch during it still wins.
    fn run_bg<R: Send + 'static>(
        &mut self,
        busy: Busy,
        cx: &mut Context<Self>,
        work: impl FnOnce() -> R + Send + 'static,
        finish: impl FnOnce(&mut Self, R, Outcome) + 'static,
    ) {
        self.run_bg_cx(busy, cx, work, move |this, result, outcome, _| {
            finish(this, result, outcome)
        });
    }

    /// [`Self::run_bg`] whose `finish` also gets the `Context` (to reschedule autosave).
    fn run_bg_cx<R: Send + 'static>(
        &mut self,
        busy: Busy,
        cx: &mut Context<Self>,
        work: impl FnOnce() -> R + Send + 'static,
        finish: impl FnOnce(&mut Self, R, Outcome, &mut Context<Self>) + 'static,
    ) {
        self.run_bg_timed(busy, cx, work, |_| false, finish);
    }

    /// [`Self::run_bg_cx`] for unlocks: a held result for which `succeeded` holds plays
    /// the [`UnlockFinish`] first (05 §2.2), then shows.
    fn run_bg_timed<R: Send + 'static>(
        &mut self,
        busy: Busy,
        cx: &mut Context<Self>,
        work: impl FnOnce() -> R + Send + 'static,
        succeeded: fn(&R) -> bool,
        finish: impl FnOnce(&mut Self, R, Outcome, &mut Context<Self>) + 'static,
    ) {
        self.busy = Some(busy);
        self.error = None;
        cx.notify();
        let task_gen = (self.epoch, self.lock_gen);
        let unsaved = std::mem::take(&mut self.takes_unsaved);
        let executor = cx.background_executor().clone();
        // The executor's clock, not `Instant::now`, so tests can drive it.
        let started = executor.now();
        let hold = if busy.is_unlock() {
            self.unlock_hold
        } else {
            Duration::ZERO
        };
        #[cfg(test)]
        let (work_time, clock) = (self.fake_work_time, executor.clone());
        // Run once, by the executor or by quit (`background.rs`); the completion likewise.
        #[cfg_attr(not(test), allow(unused_mut))]
        let (runner, mut job) = background::job(work);
        #[cfg(test)]
        {
            job.test_time = work_time;
        }
        let finish = std::rc::Rc::new(std::cell::RefCell::new(Some(finish)));
        let id = self.next_task_id();
        let (quit_job, quit_finish) = (job.clone(), finish.clone());
        #[cfg(test)]
        let (test_job, started_job) = (job.clone(), job.clone());
        self.background.push(background::Pending {
            id,
            busy,
            unsaved,
            #[cfg(test)]
            started: Box::new(move || started_job.started()),
            finish: Box::new(move |this, wait, deadline, cx| {
                match quit_job.finish_here(wait, deadline) {
                    Some(result) => {
                        if let Some(finish) = quit_finish.borrow_mut().take() {
                            this.complete_bg(busy, task_gen, None, result, finish, cx);
                        }
                    }
                    // Given up, or no result in time: its completion never runs. What it
                    // held went with the work (given up) or stays in the work until the
                    // process ends; its busy state and frozen view go here.
                    None => {
                        drop(quit_finish.borrow_mut().take());
                        this.task_given_up(busy, task_gen);
                    }
                }
            }),
            #[cfg(test)]
            start: Box::new(move || test_job.start_for_tests()),
        });
        // Known limitation: the vault is moved into `work`, and a panic in `work` that
        // the caller does not catch itself (key replacement does) aborts the whole app:
        // gpui 0.3.10's macOS dispatcher runs background tasks through an `extern "C"`
        // trampoline with no `catch_unwind` (gpui-pre-apple `dispatcher.rs`), so the
        // unwind cannot cross it. Unsaved edits in memory are lost then; vault-sync's
        // operations used here do not panic on I/O or crypto errors, they return them.
        // Only gpui's test dispatcher lets such a task end without `finish` running.
        let task = cx.background_executor().spawn(async move {
            #[cfg(test)]
            if !work_time.is_zero() {
                clock.timer(work_time).await;
            }
            runner.run();
        });
        cx.spawn(async move |this, cx| {
            task.await;
            // None: quit finished the task (or the work panicked, test dispatcher only).
            let Some(result) = job.try_result() else {
                this.update(cx, |this, _| this.background.retain(|t| t.id != id))
                    .ok();
                return;
            };
            let remaining = hold.saturating_sub(executor.now().saturating_duration_since(started));
            let ending = if hold.is_zero() || !succeeded(&result) {
                None
            } else {
                this.update(cx, |this, cx| {
                    this.start_unlock_finish(remaining, task_gen.1, cx)
                })
                .ok()
                .flatten()
            };
            let wait = ending.map_or(remaining, |f| f.duration);
            if !wait.is_zero() {
                executor.timer(wait).await;
            }
            this.update(cx, |this, cx| {
                this.background.retain(|t| t.id != id);
                if let Some(finish) = finish.borrow_mut().take() {
                    this.complete_bg(busy, task_gen, ending, result, finish, cx);
                }
            })
            .ok();
        })
        .detach();
    }

    /// Quit gave a task up (or its wait ran out): no completion runs, so what it set goes
    /// here: its busy state and its frozen view (decrypted copies of the shown items).
    fn task_given_up(&mut self, busy: Busy, task_gen: (u64, u64)) {
        if task_gen.0 == self.epoch && self.busy == Some(busy) {
            self.busy = None;
        }
        self.thaw(task_gen);
    }

    /// A `run_bg` task's work returned (here or on quit): its completion, told whether the
    /// vault was closed (`epoch` changed) or locked (`lock_gen` changed) since it began.
    fn complete_bg<R>(
        &mut self,
        busy: Busy,
        (epoch, lock_gen): (u64, u64),
        ending: Option<unlock::UnlockFinish>,
        result: R,
        finish: impl FnOnce(&mut Self, R, Outcome, &mut Context<Self>),
        cx: &mut Context<Self>,
    ) {
        let outcome = if epoch != self.epoch {
            Outcome::Closed
        } else if lock_gen != self.lock_gen {
            Outcome::Locked
        } else {
            Outcome::Fresh
        };
        // Only the state this task set: a lock that started its save meanwhile set
        // `Busy::Locking`, which must last until that save is done.
        if outcome != Outcome::Closed && self.busy == Some(busy) {
            self.busy = None;
        }
        // The frozen view goes before `finish` puts the vault back (or not).
        let stale = self.thaw((epoch, lock_gen));
        // Over with the result; a lock already cleared it, a later one has another id.
        if ending.is_some() && self.unlock_finish == ending {
            self.unlock_finish = None;
        }
        finish(self, result, outcome, cx);
        if stale {
            self.vault_changed();
        }
        cx.notify();
    }

    /// See the `content_version` field: bumped by every `vault_changed`.
    pub fn content_version(&self) -> u64 {
        self.content_version
    }

    /// Reduce-motion setting as read by the tick (`vault_macos::reduce_motion_enabled`).
    pub fn set_reduce_motion(&mut self, on: bool, cx: &mut Context<Self>) {
        if self.reduce_motion != on {
            self.reduce_motion = on;
            // gpui-component's own transitions (dialog, tabs) read gpui's flag.
            cx.set_reduce_motion(on);
            cx.notify();
        }
    }
}

/// A fresh in-memory attachment store for render tests.
/// Tests: gives a bare `SyncedVault` a backups root beside its package (`<folder>/backups`),
/// which [`AppState::install_unlocked_for_tests`] keeps.
#[cfg(test)]
pub fn test_backups_root(vault: &mut SyncedVault) {
    let folder = vault.path().parent().expect("package folder").to_owned();
    vault.set_backups_dir(Some(folder.join(local_backups::BACKUPS)));
}

#[cfg(test)]
pub fn attachments_fake() -> Arc<attachments::fake::FakeStore> {
    attachments::fake::FakeStore::new()
}

/// The entries of `recent` that are regular files (the old single-file layout).
fn legacy_files(recent: &[PathBuf]) -> HashSet<PathBuf> {
    recent.iter().filter(|p| p.is_file()).cloned().collect()
}

#[cfg(test)]
#[path = "state_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "state/format_label_tests.rs"]
mod format_label_tests;

#[cfg(test)]
#[path = "state/format5_sync_tests.rs"]
mod format5_sync_tests;

#[cfg(test)]
#[path = "state/local_tests.rs"]
mod local_tests;

#[cfg(test)]
#[path = "state/older_format_tests.rs"]
mod older_format_tests;

#[cfg(test)]
#[path = "state/unlock_restore_tests.rs"]
mod unlock_restore_tests;
