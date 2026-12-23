//! The single `AppState` entity (specs/05-ui.md §3).
//!
//! Slow work (opening, KDF calibration, unlocking) runs on gpui's background executor.
//! The `SyncedVault` is moved into that task and handed back, so the main thread never
//! blocks on Argon2. Two counters guard against results that arrive after the user moved
//! on: `epoch` changes whenever the open vault changes (switch, close) and `lock_gen`
//! whenever the vault locks. A stale unlock result is re-locked or dropped, never shown.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use crossbeam_channel::Receiver;
use gpui::{Context, SharedString, Task};
use serde::{Deserialize, Serialize};
use vault_core::{KdfParams, SecretString, Uuid, VaultError};
use vault_sync::{
    Freshness, LockOutcome, SaveBlocked, SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

use crate::biometric::{self, Biometrics};
use crate::clipboard::Clipboard;
#[cfg(not(test))]
use crate::clipboard::SystemPasteboard;
use crate::clock::{Clock, IdleClock, Stamp};
use crate::listing::{Counts, Listing};
use crate::{cloud, persist};

mod attachments;
mod audit_run;
mod confirm;
mod deleted_edit;
pub mod diagnostics;
mod edit;
mod frozen;
mod generator;
mod icon_images;
mod local;
mod local_backups;
mod locking;
mod package_repair;
mod prefs;
mod qr;
mod rotation;
mod security;
mod session;
mod sync;
mod touch_id;
mod touch_seal;
mod transfer;
mod trash;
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
pub use confirm::CONFIRM_GUARD;
pub use deleted_edit::DeletedElsewhere;
pub use edit::{ADDABLE_KINDS, EditBuffer, HistoryRemoval, Navigation, kind_name};
pub use generator::{
    CharClass, GenTab, Generator, GeneratorTarget, LENGTH_RANGE, SEPARATORS, WORDS_RANGE,
};
pub use icon_images::IconImages;
#[cfg(test)]
pub use local::LocalTag;
use local::local_of;
pub use local::{
    LocalSession, PasswordChangedMark, StaleMark, Tagged, USE_OLD_FILE, USE_THIS_VAULT,
    USE_THIS_VAULT_PROMPT,
};
#[cfg(test)]
pub use locking::LOCK_SAVE_QUIET;
pub use locking::SAVING_BEFORE_LOCK;
pub use package_repair::{OpenRepair, REPAIRED_NO_VAULT};
pub use prefs::{LoginRow, dock_icon_shown_now, set_dock_icon};
pub use qr::QrScanner;
pub use rotation::{KeyReplacement, REPLACE_KEY_HINT, REPLACE_KEY_LABEL, ROTATE_HINT};
#[cfg(test)]
pub use rotation::{enter_final_for_tests, rotation_control_for_tests};
#[cfg(test)]
pub use security::{FILE_CHANGED_SINCE_VERIFIED, KDF_CHANGED};
pub use security::{SECURITY_TAB, SecurityForm, SecurityUi};
use security::{kdf_seen_of, on_disk_kdf};
#[cfg(test)]
pub(crate) use session::HISTORY_HASHES;
#[cfg(test)]
pub(crate) use session::field_cache_test;
pub use session::{
    COPIED_TTL, CopyTarget, FocusTarget, HistoryKey, NotePrep, PreparedNote, cached_note,
    cached_totp, history_rev, parse_totp,
};
pub use sync::{BACKUPS_TRUNCATED, KEY_OFFER, RESTORE_CONFIRM};
#[cfg(test)]
pub use sync::{FOLDER_MOVED, RESTORE_REPLACED};
#[cfg(test)]
pub use sync::{LockNotice, LockNoticeMark};
#[cfg(test)]
pub use sync::{NOTHING_TO_REPAIR, PASSWORD_CHANGED_ELSEWHERE, REPAIR_FIRST};
pub use sync::{RestorePrompt, STALE_STRIP, SYNC_TAB, SyncUi, TRANSFER_TAB, disk_name, error_text};
pub use touch_id::{TouchAuto, TouchDenied, TouchIdPolicy, TouchUi};
pub use transfer::{export_cloud_hint, write_private};
pub use trash::{DELETE_RECOVERABLE, NO_DELETED_ITEMS, PURGE_CONFIRM, TRASH_INFO, expiry_text};
pub use unlock_restore::{
    BACKUP_PASSWORD, CHOOSE_BACKUP, REPLACE_BUTTON, REPLACE_CONFIRM, REPLACING_BUTTON,
    RESTORE_LINK, UnlockRestore, UnlockRestoreStep,
};

/// Target duration of one KDF derivation on this Mac (01 §6).
const KDF_TARGET: Duration = Duration::from_millis(500);
/// How long a window toast stays up per character of its message (owner report
/// 2026-12-22): between [`TOAST_MIN`] and [`TOAST_MAX`], see [`toast_ttl`].
const TOAST_PER_CHAR: Duration = Duration::from_millis(60);
/// Shortest time a window toast stays up.
pub(crate) const TOAST_MIN: Duration = Duration::from_secs(3);
/// Longest time a window toast stays up for its length (a caller may ask for longer).
pub(crate) const TOAST_MAX: Duration = Duration::from_secs(12);

/// How long a window toast showing `message` stays up: 60 ms per character, 3 s to 12 s.
pub(crate) fn toast_ttl(message: &str) -> Duration {
    let chars = u32::try_from(message.chars().count()).unwrap_or(u32::MAX);
    TOAST_PER_CHAR
        .saturating_mul(chars)
        .clamp(TOAST_MIN, TOAST_MAX)
}
/// Longest the quit hook waits for in-flight background work.
const BACKGROUND_QUIT_WAIT: Duration = Duration::from_secs(30);
/// Shortest time "Unlocking…" stays up, from the start of a password or Touch ID unlock
/// to its result (success or failure), so the card never flashes (specs/05-ui.md §2.2).
pub const MIN_UNLOCK_HOLD: Duration = Duration::from_millis(500);
/// Shortest finish animation after a successful unlock (05 §2.2).
pub const MIN_UNLOCK_FINISH: Duration = Duration::from_millis(200);
/// Locked → unlocked crossfade (05 §2.3): the main screen alone, after the finish.
pub const UNLOCK_CROSSFADE: Duration = Duration::from_millis(150);

/// A successful unlock's finish: the unlock screen stops the wheel and flares the
/// keyhole for `duration`, then the main screen replaces it and fades in for
/// [`UNLOCK_CROSSFADE`]; the hold covers both when the result is fast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnlockFinish {
    pub(crate) duration: Duration,
    /// `lock_gen` when it started: unique per finish, keys its animations.
    pub(crate) id: u64,
}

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

/// Why the unlock screen shows a message in place of its controls (05 §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnlockBlocked {
    /// The format version, or every key slot, is newer than this build understands.
    NewerVersion,
    /// The file is labelled with a previous format version this build no longer reads.
    OlderVersion,
}

impl UnlockBlocked {
    /// The unlock card's text in place of its controls.
    pub fn text(self) -> &'static str {
        match self {
            Self::NewerVersion => NEWER_VERSION,
            Self::OlderVersion => OLDER_VERSION,
        }
    }

    /// The card's block for a save block seen while locked, if it is one: a file this build
    /// cannot read by its version label.
    pub fn from_save_blocked(blocked: SaveBlocked) -> Option<Self> {
        match blocked {
            SaveBlocked::NewerVersion(_) => Some(Self::NewerVersion),
            SaveBlocked::OlderVersion(_) => Some(Self::OlderVersion),
            SaveBlocked::ForeignVault | SaveBlocked::PasswordUnlockRequired => None,
        }
    }
}

/// The unlock screen's text for [`UnlockBlocked::NewerVersion`].
pub const NEWER_VERSION: &str = "This vault was created by a newer version of Vault.";

/// The unlock screen's text for [`UnlockBlocked::OlderVersion`] (what the file's
/// unauthenticated label claims).
pub const OLDER_VERSION: &str =
    "This vault uses a previous format version that is no longer supported.";

/// Shown for a vault that fails its integrity check, and for a header whose format version
/// is not a newer one (version 0 is damage, 01 §1).
pub const DAMAGED: &str = "This vault failed its integrity check and may have been tampered with.";

/// Whether `e` reports a format version newer than this build writes. Version 0, or one
/// at or below [`vault_core::FORMAT_VERSION`], is damage and not "newer".
fn newer_version(e: &SyncError) -> bool {
    match e {
        SyncError::Vault(VaultError::UnsupportedVersion(v)) => *v > vault_core::FORMAT_VERSION,
        SyncError::Vault(VaultError::NoUsableSlot) => true,
        _ => false,
    }
}

/// Whether `e` reports a format version label below what this build reads (1 to
/// `MIN_FORMAT_VERSION - 1`, [`vault_sync::is_older_format`]); version 0 stays damage.
fn older_version(e: &SyncError) -> bool {
    matches!(e, SyncError::Vault(VaultError::UnsupportedVersion(v)) if vault_sync::is_older_format(*v))
}

/// The open or unlock failure that blocks unlocking with this build, if `e` is one.
fn unlock_blocked(e: &SyncError) -> Option<UnlockBlocked> {
    if newer_version(e) {
        Some(UnlockBlocked::NewerVersion)
    } else {
        older_version(e).then_some(UnlockBlocked::OlderVersion)
    }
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

/// Where a toast is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastPlace {
    /// Bottom centre of the window.
    Window,
    /// Bottom of the detail column ("Copied — clears in 30 s").
    Detail,
}

#[derive(Debug, Clone)]
pub struct Toast {
    pub message: SharedString,
    pub shown_at: Instant,
    pub place: ToastPlace,
    pub ttl: Duration,
    /// Drawn in the danger colour: something the user must not miss (data at risk).
    pub danger: bool,
    /// Carries an instruction (the format upgrade's "enable Touch ID again"): while it is
    /// up, a later ordinary toast is appended to it instead of replacing it.
    pub keep: bool,
    /// The part of `message` a lock keeps (scan 2026-12-05 finding 76): the toast's own
    /// words and any danger text appended to it, without the ordinary text appended after
    /// (which can name an item). `None`: all of `message`.
    pub own: Option<SharedString>,
}

impl Toast {
    /// Appends `other`'s text, if not already there. Danger text joins the part a lock
    /// keeps; ordinary text is shown only until then.
    fn append(&mut self, other: &Toast) {
        if self.message.contains(other.message.as_ref()) {
            return;
        }
        let joined = |a: &str| SharedString::from(format!("{a} {}", other.message));
        if other.danger {
            self.own = match (&self.own, self.danger) {
                (Some(own), true) => Some(joined(own)),
                (None, true) => None,
                // Ordinary words before the danger text: only the danger text is kept.
                (_, false) => Some(other.message.clone()),
            };
        } else if self.own.is_none() {
            self.own = Some(self.message.clone());
        }
        self.message = joined(&self.message);
        // Long enough for the joined text; never shorter than before.
        self.ttl = self.ttl.max(toast_ttl(&self.message));
    }

    /// Drops the ordinary text appended after the toast was first shown (a lock).
    fn drop_appended(&mut self) {
        if let Some(own) = self.own.take() {
            self.message = own;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum SyncStatus {
    #[default]
    Idle,
    Error(SharedString),
}

/// General and Sync & Backup settings (§2.5), persisted in `settings.json`. Missing keys
/// take defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `None` = never.
    pub auto_lock_minutes: Option<u32>,
    /// Lock on sleep, screen lock or fast user switch (one setting, 05 §2.5).
    pub lock_on_sleep: bool,
    pub clipboard_clear_secs: u32,
    /// Automatic snapshots on save (03 §4).
    pub backup_enabled: bool,
    /// Retention multiplier (03 §4), one of [`Settings::RETENTION_CHOICES`].
    pub retention_multiplier: f32,
    /// Touch ID policy per vault id (04 §2), tagged with the vault it belongs to (L-39,
    /// `local.rs`). No secrets. A malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub touch_id: BTreeMap<Uuid, Tagged<TouchIdPolicy>>,
    /// Light / dark override (05 §5). An unknown value falls back to the default alone.
    #[serde(deserialize_with = "lenient_scalar")]
    pub appearance: Appearance,
    /// Text size step (05 §6). An unknown value falls back to the default alone.
    #[serde(deserialize_with = "lenient_scalar")]
    pub text_size: TextSize,
    /// The first-run tips card was dismissed.
    pub onboarding_dismissed: bool,
    /// The main window's sidebar is collapsed (⌃⌘S). Per app, not per vault; the
    /// default (missing key) is expanded. An unknown value falls back to the default alone.
    #[serde(deserialize_with = "lenient_scalar")]
    pub sidebar_hidden: bool,
    /// Settings ▸ General ▸ "Show Vault in Dock" (05 §2.5, 04 §5b). Missing or
    /// unparsable = shown.
    #[serde(default = "shown", deserialize_with = "lenient_shown")]
    pub show_in_dock: bool,
    /// Argon2 costs each vault's header had at the last password unlock, create, password
    /// change or re-calibration on this Mac (security review 2026-11-26 L-01), tagged like
    /// `touch_id`. No secrets. A malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub kdf_seen: BTreeMap<Uuid, Tagged<KdfSeen>>,
    /// Newest item and slot stamps of each vault's file as this Mac last unlocked, merged or
    /// saved it (security review 2026-11-26 I-02), tagged like `touch_id`. Never lowered.
    /// No secrets. A malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub freshness_seen: BTreeMap<Uuid, Tagged<FreshnessSeen>>,
    /// Vaults whose file was below `freshness_seen` at an unlock and not yet accepted
    /// (security review 2026-11-28 L-37): the stale-file strip shows while the vault is
    /// unlocked. Cleared only by "Keep this version" or a restore on this Mac. No
    /// secrets. Tagged like `touch_id`; a list of ids from an older build reads as
    /// unclaimed entries. A malformed entry is dropped alone.
    #[serde(deserialize_with = "local::lenient_stale")]
    pub stale_vaults: BTreeMap<Uuid, Tagged<StaleMark>>,
    /// Vaults whose master password was changed on another Mac while this Mac held them
    /// (`SyncEvent::PasswordChangedElsewhere`, decision 2026-12-04): the next unlock must be
    /// by password (no Touch ID, the unlock card's notice), after a relaunch too. Cleared
    /// only by a master-password unlock of that vault. Before an unlock any entry of the id
    /// counts (entries are hints then, fail closed). No secrets. Tagged like `touch_id`; a
    /// malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub password_changed: BTreeMap<Uuid, Tagged<PasswordChangedMark>>,
    /// The unlock card's line after a lock while a key mismatch stood (format 5 package 6,
    /// review XA2): its kind only, so it outlives a quit. Shown for any entry of the id
    /// before an unlock; removed by the next successful unlock of that vault, whichever
    /// file it opens, so never judged for ownership. No secrets. Tagged like `touch_id`
    /// with the locked session; a malformed or unknown entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub lock_notices: BTreeMap<Uuid, Tagged<sync::LockNoticeMark>>,
    /// Folders of the last plaintext writes (CSV export, "Save decrypted copy…"), newest
    /// first, at most `plain_temps::MAX_DIRS`: swept for stale temps at launch and after
    /// each unlock (security review 2026-11-28 I-20). Folders only, never a file name. A
    /// malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_dirs")]
    pub plain_temp_dirs: Vec<PathBuf>,
}

/// The freshness anchor of one vault: the largest stamps and record count of a file version
/// this Mac authenticated or wrote (0 = none seen; a missing key reads as 0).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FreshnessSeen {
    pub max_item_modified_at: u64,
    pub slots_modified_at: u64,
    pub item_count: u64,
}

impl FreshnessSeen {
    fn of(f: &Freshness) -> Self {
        Self {
            max_item_modified_at: f.max_item_modified_at.unwrap_or(0),
            slots_modified_at: f.slots_modified_at.unwrap_or(0),
            item_count: f.item_count as u64,
        }
    }

    /// Whether `peer` lacks a state this anchor has seen: either stamp is older (a missing
    /// stamp counts as 0, which is older only than a recorded one), or it holds fewer item
    /// records. Records never leave a file today: deletes keep a tombstone record, and
    /// core's `purge_tombstones_older_than` (which would drop them) is unused. If it is ever
    /// called, the count must stop counting here or every purge reads as a rollback.
    pub fn is_newer_than(&self, peer: &Freshness) -> bool {
        let peer = Self::of(peer);
        peer.max_item_modified_at < self.max_item_modified_at
            || peer.slots_modified_at < self.slots_modified_at
            || peer.item_count < self.item_count
    }

    /// Each stamp raised to `f`'s where that is newer, ignoring any stamp of `f` more than
    /// [`FRESHNESS_SKEW_MS`] ahead of `now_ms` (security review 2026-11-28 L-38): a forged
    /// or clock-skewed stamp must not make every authentic file read as stale.
    pub fn raised_within(self, f: &Freshness, now_ms: u64) -> Self {
        let f = Self::of(f).within(now_ms);
        Self {
            max_item_modified_at: self.max_item_modified_at.max(f.max_item_modified_at),
            slots_modified_at: self.slots_modified_at.max(f.slots_modified_at),
            item_count: self.item_count.max(f.item_count),
        }
    }

    /// This anchor with every stamp more than [`FRESHNESS_SKEW_MS`] ahead of `now_ms`
    /// forgotten (read as 0). Applied on read, so an anchor stored above the bound (an
    /// older build, an edited settings.json) heals: clamping it to the bound instead
    /// would stay ahead of every authentic file, since the bound moves with the clock.
    pub fn within(self, now_ms: u64) -> Self {
        let bound = now_ms.saturating_add(FRESHNESS_SKEW_MS);
        let keep = |stamp: u64| if stamp > bound { 0 } else { stamp };
        Self {
            max_item_modified_at: keep(self.max_item_modified_at),
            slots_modified_at: keep(self.slots_modified_at),
            item_count: self.item_count,
        }
    }
}

/// How far ahead of this Mac's clock a file's stamp may lie and still raise the freshness
/// anchor: one day, in milliseconds (L-38).
pub const FRESHNESS_SKEW_MS: u64 = 24 * 60 * 60 * 1000;

/// The Argon2 costs of a vault header as last seen on this Mac (no salt: a password change
/// draws a new one, and only the costs make a correct password slow or fail).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfSeen {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl From<&KdfParams> for KdfSeen {
    fn from(p: &KdfParams) -> Self {
        Self {
            m_cost_kib: p.m_cost_kib,
            t_cost: p.t_cost,
            p_cost: p.p_cost,
        }
    }
}

/// A per-vault map keeping every entry whose key is a UUID and whose value parses; the
/// others are dropped, and a value that is not a map at all is an empty map.
fn lenient_map<'de, D, T>(d: D) -> Result<BTreeMap<Uuid, T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    Ok(match Loose::deserialize(d)? {
        Loose::Map(map) => entries_of(map),
        _ => BTreeMap::new(),
    })
}

/// The entries of a per-vault map whose key is a UUID and whose value parses as `T`.
fn entries_of<T: serde::de::DeserializeOwned>(
    map: serde_json::Map<String, serde_json::Value>,
) -> BTreeMap<Uuid, T> {
    map.into_iter()
        .filter_map(|(k, v)| Some((k.parse().ok()?, serde_json::from_value(v).ok()?)))
        .collect()
}

/// [`lenient_map`] for the list of folders to sweep: absolute paths only, de-duplicated,
/// at most `plain_temps::MAX_DIRS`.
fn lenient_dirs<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<PathBuf>, D::Error> {
    let Loose::List(dirs) = Loose::deserialize(d)? else {
        return Ok(Vec::new());
    };
    let mut out: Vec<PathBuf> = Vec::new();
    for dir in dirs
        .into_iter()
        .filter_map(Loose::into_str)
        .map(PathBuf::from)
    {
        if dir.is_absolute() && !out.contains(&dir) && out.len() < crate::plain_temps::MAX_DIRS {
            out.push(dir);
        }
    }
    Ok(out)
}

fn shown() -> bool {
    true
}

/// [`lenient_scalar`] for a bool whose default is `true`.
fn lenient_shown<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(match Loose::deserialize(d)? {
        Loose::Bool(b) => b,
        _ => true,
    })
}

/// Deserializes `T`, or its default if the value does not parse: one bad key in a
/// hand-edited settings.json must not reset every other setting. For fields inside a
/// per-vault entry, which is already a `serde_json::Value` ([`Loose::Map`]); top-level
/// settings use [`lenient_scalar`].
fn lenient<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Default,
{
    let value = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

/// [`lenient`] for a top-level setting that is a bool or a unit enum spelled as a string,
/// without buffering the value: anything else is skipped and reads as the default.
fn lenient_scalar<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Default,
{
    use serde::de::IntoDeserializer;
    type E = serde::de::value::Error;
    let parsed = match Loose::deserialize(d)? {
        Loose::Bool(b) => T::deserialize(IntoDeserializer::<'_, E>::into_deserializer(b)),
        Loose::Str(s) => T::deserialize(IntoDeserializer::<'_, E>::into_deserializer(s.as_str())),
        _ => return Ok(T::default()),
    };
    Ok(parsed.unwrap_or_default())
}

/// One settings value read without buffering anything it does not need (APP-1, after
/// RUSTSEC-2026-0650): a bool or a string as such; a map of per-vault entries with each
/// entry's value kept alone as a `serde_json::Value`, so that one malformed entry drops
/// alone (the only `Value`s built from settings.json, each bounded by the file cap and
/// serde_json's nesting limit); a list one element at a time, each read like this but
/// never as a map (the lists hold strings); anything else skipped through `IgnoredAny`.
enum Loose {
    Bool(bool),
    Str(String),
    Map(serde_json::Map<String, serde_json::Value>),
    List(Vec<Loose>),
    Other,
}

impl Loose {
    fn into_str(self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for Loose {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(LooseVisitor {
            list_element: false,
        })
    }
}

/// [`Loose`]'s visitor; `list_element` skips a map (nothing stored in a list is one).
struct LooseVisitor {
    list_element: bool,
}

/// A list element: [`Loose`] with any map or nested list skipped.
struct LooseElement(Loose);

impl<'de> Deserialize<'de> for LooseElement {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(LooseVisitor { list_element: true })
            .map(LooseElement)
    }
}

impl<'de> serde::de::Visitor<'de> for LooseVisitor {
    type Value = Loose;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, b: bool) -> Result<Loose, E> {
        Ok(Loose::Bool(b))
    }

    fn visit_str<E>(self, s: &str) -> Result<Loose, E> {
        Ok(Loose::Str(s.to_owned()))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Loose, E> {
        Ok(Loose::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Loose, E> {
        Ok(Loose::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Loose, E> {
        Ok(Loose::Other)
    }

    fn visit_unit<E>(self) -> Result<Loose, E> {
        Ok(Loose::Other)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Loose, A::Error> {
        use serde::de::IgnoredAny;
        if self.list_element {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(Loose::Other);
        }
        let mut out = Vec::new();
        while let Some(LooseElement(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Loose::List(out))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Loose, A::Error> {
        use serde::de::IgnoredAny;
        if self.list_element {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(Loose::Other);
        }
        // Inserted in order, a repeated key replacing the earlier value in place: the same
        // map a `serde_json::Value::Object` holds.
        let mut out = serde_json::Map::new();
        while let Some((k, v)) = map.next_entry::<String, serde_json::Value>()? {
            out.insert(k, v);
        }
        Ok(Loose::Map(out))
    }
}

/// Settings ▸ General ▸ Appearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Follow system",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

/// Settings ▸ General ▸ Text size: scales the base font, rem-based spacing and list rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextSize {
    #[default]
    Default,
    Large,
    Larger,
}

impl TextSize {
    pub const ALL: [Self; 3] = [Self::Default, Self::Large, Self::Larger];

    pub fn scale(self) -> f32 {
        match self {
            Self::Default => 1.0,
            Self::Large => 1.15,
            Self::Larger => 1.3,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::Large => "Large",
            Self::Larger => "Larger",
        }
    }
}

impl Settings {
    /// Choices offered in the General tab.
    pub const AUTO_LOCK_CHOICES: [Option<u32>; 5] = [Some(1), Some(5), Some(15), Some(60), None];
    pub const CLIPBOARD_CHOICES: [u32; 4] = [15, 30, 60, 90];
    /// Segments offered in the Sync & Backup tab, within vault-sync's 0.5-4.0 range.
    pub const RETENTION_CHOICES: [f32; 4] = [0.5, 1.0, 2.0, 4.0];

    /// Replaces values outside the offered choices (hand-edited or corrupt settings.json)
    /// with the defaults, so `0` can never mean "lock immediately" or "clear at once".
    pub fn sanitized(mut self) -> Self {
        let defaults = Self::default();
        if !Self::AUTO_LOCK_CHOICES.contains(&self.auto_lock_minutes) {
            self.auto_lock_minutes = defaults.auto_lock_minutes;
        }
        if !Self::CLIPBOARD_CHOICES.contains(&self.clipboard_clear_secs) {
            self.clipboard_clear_secs = defaults.clipboard_clear_secs;
        }
        if !Self::RETENTION_CHOICES.contains(&self.retention_multiplier) {
            self.retention_multiplier = defaults.retention_multiplier;
        }
        self
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: Some(5),
            lock_on_sleep: true,
            clipboard_clear_secs: 30,
            backup_enabled: true,
            retention_multiplier: vault_sync::RETENTION_MULTIPLIER_DEFAULT,
            touch_id: BTreeMap::new(),
            appearance: Appearance::System,
            text_size: TextSize::Default,
            onboarding_dismissed: false,
            sidebar_hidden: false,
            show_in_dock: true,
            kdf_seen: BTreeMap::new(),
            freshness_seen: BTreeMap::new(),
            stale_vaults: BTreeMap::new(),
            password_changed: BTreeMap::new(),
            lock_notices: BTreeMap::new(),
            plain_temp_dirs: Vec::new(),
        }
    }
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
    /// The lock's background task while it runs (quit finishes it: `locking.rs`).
    lock_task: Option<locking::LockTask>,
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
    /// Completion signal of the latest `run_bg` work, for the quit hook.
    background_done: Option<Receiver<()>>,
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
    /// other toast is up ([`SETTINGS_RESET`]). Cleared once shown.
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
            lock_task: None,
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
            background_done: None,
            toast_dismiss: None,
            toast_restarted: false,
            toast_held: false,
            pending_unlock_toast: None,
            settings_reset_notice: false,
            protect_toast: false,
        }
    }

    /// Starts with persisted settings (`main`); tests keep the defaults.
    pub fn with_settings(mut self, settings: Settings) -> Self {
        self.settings = settings;
        self
    }

    /// Writes settings.json (not in tests, unless one set [`Self::settings_dir`]).
    pub(crate) fn write_settings(&self) {
        if let Some(dir) = &self.settings_dir {
            persist::save_settings_to(dir, &self.settings);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_settings_dir_for_tests(&mut self, dir: PathBuf) {
        self.settings_dir = Some(dir);
    }

    /// `reset`: settings.json was unreadable and reset (`persist::load_settings_checked`).
    pub fn with_settings_reset(mut self, reset: bool) -> Self {
        self.settings_reset_notice = reset;
        self
    }

    /// Settings sheet edits: applied live (auto-lock and clipboard read `self.settings`
    /// each time) and written to settings.json.
    pub fn update_settings(&mut self, cx: &mut Context<Self>, f: impl FnOnce(&mut Settings)) {
        let before = self.settings.clone();
        f(&mut self.settings);
        self.settings = self.settings.clone().sanitized();
        if self.settings != before {
            self.apply_backup_settings();
            if (self.settings.appearance, self.settings.text_size)
                != (before.appearance, before.text_size)
            {
                crate::theme::set_prefs(&self.settings, cx);
                crate::theme::reapply(cx);
            }
            // `persist_recent` is off in tests: they never touch the activation policy.
            if self.persist_recent && self.settings.show_in_dock != before.show_in_dock {
                prefs::apply_dock_icon(self.settings.show_in_dock, cx);
            }
            self.write_settings();
            cx.notify();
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

    pub fn touch_activity(&mut self) {
        let now = self.clock.now();
        self.idle.reset(now);
    }

    /// In-app keyboard or mouse input. If the Mac slept since the last tick and the idle
    /// limit passed meanwhile (sleep included), locks instead: the input that woke the
    /// Mac must not keep the vault open (L-13). Returns whether it locked, so the caller
    /// can stop the event. An overdue clipboard clear runs first.
    pub fn note_activity(&mut self, cx: &mut Context<Self>) -> bool {
        let now = self.clock.now();
        self.expire_clipboard_if_due(now);
        let idle = self.idle.advance(now);
        if self.last_tick.slept_until(now) && self.idle_limit().is_some_and(|limit| idle >= limit) {
            self.lock(cx);
            return true;
        }
        self.idle.reset(now);
        false
    }

    pub fn show_toast(&mut self, message: impl Into<SharedString>, cx: &mut Context<Self>) {
        self.toast_at(message, ToastPlace::Window, TOAST_MIN, cx);
    }

    /// Shows a toast and schedules its dismissal after `ttl`.
    /// Whether a danger toast (unsaved edits lost) is still up.
    pub fn danger_toast_showing(&self) -> bool {
        self.toast
            .as_ref()
            .is_some_and(|t| t.danger && (self.toast_held || t.shown_at.elapsed() < t.ttl))
    }

    /// The one setter for `toast`. A danger toast that has not expired is never replaced
    /// by an ordinary one: the newer text is appended to it instead, so the warning stays
    /// up for its full time. A held danger toast (no window has shown it yet) drops the
    /// ordinary one instead. Returns whether `toast` became the toast shown.
    pub(super) fn set_toast(&mut self, toast: Toast) -> bool {
        if self.protect_toast
            && let Some(current) = self.toast.as_mut()
        {
            if toast.danger && !current.message.contains(toast.message.as_ref()) {
                current.append(&toast);
                current.danger = true;
                current.ttl = current.ttl.max(toast.ttl);
            }
            return false;
        }
        // An instruction still up (the upgrade notice) is never replaced by an ordinary
        // window toast of the same unlock (a failed first snapshot's "backup failed", say):
        // the newer text follows it, and the toast's clock restarts so the appended text
        // gets its full time (a dismissal scheduled for the old `shown_at` then finds a
        // different toast and does nothing; `toast_at` schedules the new one). Copy
        // feedback (the detail pill, 05 §2.3: never held, never appended) is not this.
        if !toast.danger
            && toast.place == ToastPlace::Window
            && let Some(current) = self.toast.as_mut()
            && current.keep
            && (self.toast_held || current.shown_at.elapsed() < current.ttl)
        {
            if !current.message.contains(toast.message.as_ref()) {
                current.append(&toast);
                let left = current.ttl.saturating_sub(current.shown_at.elapsed());
                current.shown_at = Instant::now();
                current.ttl = left.max(toast.ttl).max(toast_ttl(&current.message));
                self.toast_restarted = true;
            }
            return false;
        }
        if !toast.danger && self.danger_toast_showing() {
            if !self.toast_held
                && let Some(current) = self.toast.as_mut()
                && !current.message.contains(toast.message.as_ref())
            {
                current.append(&toast);
            }
            return false;
        }
        self.toast = Some(toast);
        self.toast_held = false;
        true
    }

    /// A held key-replacement result at unlock: appended to a danger toast still standing
    /// (shown or held), one danger toast with both sentences; otherwise it replaces the
    /// toast up and is protected for the rest of this unlock (`protect_toast`).
    fn release_unlock_toast(&mut self) {
        let Some(mut toast) = self.pending_unlock_toast.take() else {
            return;
        };
        if self.danger_toast_showing()
            && let Some(current) = self.toast.as_mut()
        {
            current.append(&toast);
            return;
        }
        toast.shown_at = Instant::now();
        self.set_toast(toast);
        self.protect_toast = true;
    }

    /// A lock: a standing danger toast stays with its own words only
    /// ([`Toast::drop_appended`]); any other toast goes.
    fn keep_only_danger_toast(&mut self) {
        if self.danger_toast_showing() {
            if let Some(toast) = self.toast.as_mut() {
                toast.drop_appended();
            }
        } else {
            self.toast = None;
            self.toast_dismiss = None;
            self.toast_held = false;
        }
    }

    /// The unlock that released a held result is over: toasts behave as usual again.
    pub(super) fn end_unlock_toasts(&mut self) {
        self.protect_toast = false;
    }

    /// Stops the clock of the window toast up now if no main window exists; held, it
    /// waits for [`Self::release_held_toast`]. A held danger toast is never replaced.
    /// Returns whether the toast is held.
    fn hold_toast_if_windowless(&mut self, cx: &gpui::App) -> bool {
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.place == ToastPlace::Window)
            && crate::actions::main_window(cx).is_none()
        {
            self.toast_held = true;
            self.toast_dismiss = None;
        }
        self.toast_held
    }

    /// A main window opened: a held toast shows now for its full time.
    pub fn release_held_toast(&mut self, cx: &mut Context<Self>) {
        if !std::mem::take(&mut self.toast_held) {
            return;
        }
        if let Some(toast) = self.toast.as_mut() {
            toast.shown_at = Instant::now();
            let (shown_at, ttl) = (toast.shown_at, toast.ttl);
            self.dismiss_toast_after(shown_at, ttl, cx);
            cx.notify();
        }
    }

    fn dismiss_toast_after(&mut self, shown_at: Instant, ttl: Duration, cx: &mut Context<Self>) {
        self.toast_dismiss = Some(cx.spawn(async move |this, cx| {
            let (mut waited, mut wait) = (Duration::ZERO, ttl);
            loop {
                cx.background_executor().timer(wait).await;
                waited += wait;
                // The same toast: closed, or waited on if its time grew (text appended).
                let more = this.update(cx, |this, cx| {
                    let t = this.toast.as_ref().filter(|t| t.shown_at == shown_at)?;
                    if t.ttl > waited {
                        return Some(t.ttl - waited);
                    }
                    this.toast = None;
                    cx.notify();
                    None
                });
                match more {
                    Ok(Some(more)) => wait = more,
                    _ => break,
                }
            }
        }));
    }

    /// Shows a toast for `ttl`; a window toast at least for its length ([`toast_ttl`]).
    /// The detail pill ("Copied") keeps its own short `ttl`.
    pub fn toast_at(
        &mut self,
        message: impl Into<SharedString>,
        place: ToastPlace,
        ttl: Duration,
        cx: &mut Context<Self>,
    ) {
        let message = message.into();
        let ttl = match place {
            ToastPlace::Window => ttl.max(toast_ttl(&message)),
            ToastPlace::Detail => ttl,
        };
        let shown_at = Instant::now();
        let shown = self.set_toast(Toast {
            message,
            shown_at,
            place,
            ttl,
            danger: false,
            keep: false,
            own: None,
        });
        // Held (no main window): no dismiss task until a window releases it.
        if shown && !self.hold_toast_if_windowless(cx) {
            self.dismiss_toast_after(shown_at, ttl, cx);
        }
        // Appended to a kept toast whose clock restarted: its dismissal, from now.
        if std::mem::take(&mut self.toast_restarted)
            && !self.toast_held
            && let Some(t) = self.toast.as_ref()
        {
            let (shown_at, ttl) = (t.shown_at, t.ttl);
            self.dismiss_toast_after(shown_at, ttl, cx);
        }
        cx.notify();
    }

    /// Opens the vault package at `path` (locked) and shows the unlock screen.
    pub fn open_vault(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.open_vault_at(path, false, cx);
    }

    /// [`Self::open_vault`]; `after_repair` is the retry after the choose card's Repair,
    /// which words a missing `vault.bin` differently and offers no second Repair.
    fn open_vault_at(&mut self, path: PathBuf, after_repair: bool, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) || self.busy.is_some() {
            return;
        }
        self.close_vault(cx);
        let (device_id, task_path) = (self.device_id, path.clone());
        self.run_bg(
            Busy::Opening,
            cx,
            move || SyncedVault::open(&task_path, device_id, cloud::hooks()),
            move |this, result, outcome| {
                if outcome == Outcome::Closed {
                    return;
                }
                match result {
                    Ok(vault) => {
                        this.install(vault, true);
                        this.remember(&path);
                        this.touch.auto = TouchAuto::OnAppear;
                        this.screen = Screen::Unlock;
                    }
                    // A newer file: show the unlock card with the reason, so the user
                    // sees which vault it is and can leave with "Open another vault…".
                    Err(e) if let Some(blocked) = unlock_blocked(&e) => {
                        this.vault_path = Some(path.clone());
                        this.remember(&path);
                        this.unlock_blocked = Some(blocked);
                        this.screen = Screen::Unlock;
                    }
                    Err(e) => {
                        let mut message = error_message(&e);
                        let mut repair = None;
                        match &e {
                            // Only a vanished package leaves recents; a package that lost
                            // its vault.bin stays, the message says what is wrong.
                            SyncError::NoVault(p) if p == &path => this.forget(&path),
                            // A plain file remembered from before the package layout is
                            // flagged in recents. A plain file just picked in the open
                            // panel is simply not a package.
                            SyncError::NotAPackage(_) if this.recent_vaults.contains(&path) => {
                                this.legacy_recents.insert(path.clone());
                                message = LEGACY_LAYOUT.into();
                            }
                            // The damaged entry was a folder named `vault.bin`, now aside.
                            SyncError::NoVault(p)
                                if after_repair
                                    && p.file_name().is_some_and(|n| n == VAULT_FILE_NAME) =>
                            {
                                message = REPAIRED_NO_VAULT.into();
                            }
                            // A broken `.lock` or `vault.bin` (L-33): the card offers
                            // Repair for exactly these two.
                            SyncError::UnsafePackageEntry(entry) => {
                                message = damaged_entry_message(entry);
                                repair = package_repair::repairable_package(entry, &path);
                            }
                            _ => {}
                        }
                        let message: SharedString = message.into();
                        this.open_repair = repair.map(|package| OpenRepair {
                            open: path.clone(),
                            package,
                            message: message.clone(),
                        });
                        this.error = Some(message);
                    }
                }
            },
        );
    }

    /// Calibrates the KDF, creates a new vault at `path` and shows it unlocked.
    pub fn create_vault(&mut self, path: PathBuf, password: SecretString, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) || self.busy.is_some() {
            return;
        }
        self.close_vault(cx);
        let (device_id, task_path) = (self.device_id, path.clone());
        self.run_bg_cx(
            Busy::Calibrating,
            cx,
            move || {
                let kdf = KdfParams::calibrate(KDF_TARGET);
                SyncedVault::create(&task_path, &password, kdf, device_id, cloud::hooks())
            },
            move |this, result, outcome, cx| match result {
                Ok(mut vault) => {
                    // The file exists now whatever the user did meanwhile.
                    this.remember(&path);
                    match outcome {
                        Outcome::Fresh => {
                            let seen = kdf_seen_of(&vault);
                            this.install(vault, false);
                            this.remember_kdf(seen, cx);
                            this.unlocked_cx(cx);
                            this.end_unlock_toasts();
                            this.password_unlocked(true, true);
                            this.show_onboarding = true;
                        }
                        Outcome::Locked => {
                            let (seen, session) = (kdf_seen_of(&vault), local_of(&vault));
                            let outcome = lock_vault(&mut vault);
                            this.report_lock(None, &outcome);
                            this.install(vault, true);
                            this.claim_local(session, true);
                            this.remember_kdf(seen, cx);
                            this.screen = Screen::Unlock;
                        }
                        // Dropping zeroizes the keys.
                        Outcome::Closed => this.report_lock(None, &lock_vault(&mut vault)),
                    }
                }
                Err(e) if outcome != Outcome::Closed => {
                    this.error = Some(error_message(&e).into());
                }
                Err(_) => {}
            },
        );
    }

    /// Verifies `password` on a background thread and unlocks on success.
    pub fn unlock(&mut self, password: SecretString, cx: &mut Context<Self>) {
        if self.busy.is_some() || !self.locked {
            return;
        }
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        local_backups::unclaimed(&mut vault);
        let env = self.unlock_env();
        self.run_bg_timed(
            Busy::Unlocking,
            cx,
            move || {
                let watch = touch_seal::ProofWatch::before_unlock(&vault);
                let before = format_before(&vault);
                let result = vault.unlock(&password);
                let after = match result {
                    Ok(()) => Some(after_password_unlock(
                        &mut vault, &password, &env, &watch, before,
                    )),
                    Err(_) => None,
                };
                // L-01: the costs the file asks for now, to compare with the last ones seen.
                let on_disk = match result {
                    Err(SyncError::Vault(VaultError::WrongPassword)) => on_disk_kdf(&vault),
                    _ => None,
                };
                (vault, result.map(|()| after), on_disk)
            },
            |(_, result, ..)| result.is_ok(),
            |this, (mut vault, result, on_disk), outcome, cx| match (outcome, result) {
                // The user switched or closed the vault meanwhile; dropping zeroizes it.
                (Outcome::Closed, _) => this.report_lock(None, &lock_vault(&mut vault)),
                (Outcome::Fresh, Ok(Some(after))) => {
                    this.password_unlock_fresh(vault, after, cx);
                }
                (Outcome::Locked, Ok(Some(after))) => {
                    this.password_unlock_locked(vault, after, cx);
                }
                (_, Ok(None)) => unreachable!("an unlock that succeeded has its follow-up"),
                (_, Err(e)) if let Some(blocked) = unlock_blocked(&e) => {
                    this.vault = Some(vault);
                    this.unlock_blocked = Some(blocked);
                    // The card hides the restore flow: its password goes now.
                    this.end_unlock_restore();
                }
                (outcome, Err(e)) => {
                    this.vault = Some(vault);
                    // The unlock-screen restore's own check (L-47): not a card attempt.
                    if outcome == Outcome::Fresh && this.restore_check_failed(&e, cx) {
                        return;
                    }
                    this.unlock_failures = this.unlock_failures.wrapping_add(1);
                    this.error = Some(this.unlock_error_message(&e, on_disk).into());
                    // L-47: the unlock card's restore link, when this Mac has a backup.
                    if outcome == Outcome::Fresh && unlock_restore::offers_restore(&e) {
                        this.offer_unlock_restore();
                    }
                }
            },
        );
    }

    /// What a password unlock's thread needs after `SyncedVault::unlock` succeeded.
    pub(super) fn unlock_env(&self) -> UnlockEnv {
        UnlockEnv {
            check: self.touch_check(),
            bio: self.biometrics.clone(),
            device_id: self.device_id,
            hooks: cloud::hooks(),
        }
    }

    /// A password unlock that succeeded with nothing locked or closed meanwhile: the one
    /// place its main-thread steps live (the unlock, and the unlock-screen restore whose
    /// file opened after all, L-47).
    pub(super) fn password_unlock_fresh(
        &mut self,
        vault: SyncedVault,
        after: AfterUnlock,
        cx: &mut Context<Self>,
    ) {
        let (seen, session) = (kdf_seen_of(&vault), local_of(&vault));
        self.vault = Some(vault);
        // First: every write below goes to this vault's own entries (L-39).
        self.claim_local(session, true);
        self.remember_kdf(seen, cx);
        // A stale file raises the strip, which no later toast can hide (L-37).
        self.unlocked_from(after.opened, cx);
        self.password_unlocked(true, after.proven);
        self.stale_cleaned(after.cleaned);
        self.format_upgraded(after.upgraded);
        // The unlock merged the file on disk: our enclave slot may be gone.
        if self.recheck_touch_slot() {
            self.set_toast(Toast::window(touch_id::SLOT_GONE));
        }
        self.end_unlock_toasts();
    }

    /// [`Self::password_unlock_fresh`] for a session locked while the unlock ran.
    pub(super) fn password_unlock_locked(
        &mut self,
        vault: SyncedVault,
        after: AfterUnlock,
        cx: &mut Context<Self>,
    ) {
        let (seen, session) = (kdf_seen_of(&vault), local_of(&vault));
        self.vault = Some(vault);
        // Claimed first, so the lock keeps unsaved state in the right folder.
        self.claim_local(session, true);
        // Before the lock: the Touch ID entry is sealed under the key (04 §2).
        self.password_unlocked(false, after.proven);
        if let Some(vault) = self.vault.as_mut() {
            let outcome = lock_vault(vault);
            self.report_lock(None, &outcome);
        }
        self.remember_kdf(seen, cx);
        self.stale_cleaned(after.cleaned);
        self.format_upgraded(after.upgraded);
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
        let (epoch, lock_gen) = (self.epoch, self.lock_gen);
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
        // Signalled when `work` returns, so quit can wait for it (`wait_for_background`).
        let (done_tx, done_rx) = crossbeam_channel::bounded::<()>(1);
        self.background_done = Some(done_rx);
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
            let result = work();
            let _ = done_tx.send(());
            result
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let remaining = hold.saturating_sub(executor.now().saturating_duration_since(started));
            let ending = if hold.is_zero() || !succeeded(&result) {
                None
            } else {
                this.update(cx, |this, cx| {
                    this.start_unlock_finish(remaining, lock_gen, cx)
                })
                .ok()
                .flatten()
            };
            let wait = ending.map_or(remaining, |f| f.duration);
            if !wait.is_zero() {
                executor.timer(wait).await;
            }
            this.update(cx, |this, cx| {
                let outcome = if epoch != this.epoch {
                    Outcome::Closed
                } else if lock_gen != this.lock_gen {
                    Outcome::Locked
                } else {
                    Outcome::Fresh
                };
                // Only the state this task set: a lock that started its save meanwhile set
                // `Busy::Locking`, which must last until that save is done.
                if outcome != Outcome::Closed && this.busy == Some(busy) {
                    this.busy = None;
                }
                // The frozen view goes before `finish` puts the vault back (or not).
                let stale = this.thaw((epoch, lock_gen));
                // Over with the result; a lock already cleared it, a later one has another id.
                if ending.is_some() && this.unlock_finish == ending {
                    this.unlock_finish = None;
                }
                finish(this, result, outcome, cx);
                if stale {
                    this.vault_changed();
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Starts the finish of a successful unlock with `remaining` hold left, unless Reduce
    /// Motion is on or the vault locked (or closed, which locks) since `lock_gen`.
    fn start_unlock_finish(
        &mut self,
        remaining: Duration,
        lock_gen: u64,
        cx: &mut Context<Self>,
    ) -> Option<UnlockFinish> {
        if self.reduce_motion || lock_gen != self.lock_gen {
            return None;
        }
        let finish = UnlockFinish {
            duration: remaining
                .saturating_sub(UNLOCK_CROSSFADE)
                .max(MIN_UNLOCK_FINISH),
            id: lock_gen,
        };
        self.unlock_finish = Some(finish);
        cx.notify();
        Some(finish)
    }

    /// [`Self::unlocked`] from a context that can schedule work: content the unlock sweep
    /// stripped is written by the next autosave, not left on disk until the next edit.
    fn unlocked_cx(&mut self, cx: &mut Context<Self>) {
        let on_disk = self.vault.as_ref().and_then(SyncedVault::on_disk_freshness);
        self.unlocked_from(on_disk, cx);
    }

    /// [`Self::unlocked_cx`] judging `opened`, the file as the unlock opened it (a password
    /// unlock may rewrite it before this runs: format upgrade, stale Touch ID cleanup).
    fn unlocked_from(&mut self, opened: Option<Freshness>, cx: &mut Context<Self>) {
        if self.unlocked() > 0 {
            self.schedule_autosave(cx);
        }
        // Once per unlock; a later toast of the same unlock (format upgrade, Touch ID
        // slot gone) replaces it.
        if self
            .vault
            .as_ref()
            .and_then(SyncedVault::vault)
            .is_some_and(|v| v.header().kdf.below_recommended())
        {
            self.set_toast(Toast::window(WEAK_KDF));
        }
        // I-02: judge the file just opened against this Mac's anchor, then raise the
        // anchor to it (a rewrite by the unlock itself counts from the next save). Below
        // the anchor: the persistent stale-file strip (L-37), not a toast.
        if self.below_anchor(opened) {
            self.set_stale_flag(true);
        }
        self.raise_freshness_to(opened);
        self.sweep_plain_temps(cx);
        // Last in here, and protected from the unlock's later toasts.
        self.release_unlock_toast();
        self.show_settings_reset_if_free(cx);
        // The password audit's scoring, off the main thread (finding 11).
        self.kick_audit(cx);
    }

    /// The settings-reset notice (scan 2026-12-04 C) once the vault is unlocked and the toast
    /// slot is free: after the unlock's own toasts (WEAK_KDF, a format upgrade, a held
    /// result, a danger toast) had their time, never in place of one. Pending until shown;
    /// the tick retries.
    fn show_settings_reset_if_free(&mut self, cx: &mut Context<Self>) {
        if !self.settings_reset_notice
            || self.locked
            || self.screen != Screen::Main
            || self.toast.is_some()
            || self.protect_toast
        {
            return;
        }
        self.show_toast(SETTINGS_RESET, cx);
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.message == SETTINGS_RESET)
        {
            self.settings_reset_notice = false;
        }
    }

    /// Shows the unlocked vault. Returns how many trashed items the sweep stripped (the
    /// vault is then dirty; [`Self::unlocked_cx`] schedules their save).
    fn unlocked(&mut self) -> usize {
        self.apply_backup_settings();
        self.sync.save_failing = false;
        // The unlock re-read the file; a refusal from before the lock no longer applies,
        // unless the file on disk still refuses saves (05 §2.3).
        self.clear_save_blocked();
        self.reraise_save_blocked();
        self.locked = false;
        self.error = None;
        self.unlock_blocked = None;
        self.sync.locked_in_mismatch = false;
        self.set_lock_notice(None);
        // From the vault, not from event timing (L-64): copies this unlock offered.
        self.sync.key_offer_error = None;
        self.show_key_offers();
        // Items past the 30 days go before anything shows them (05 §2.3), and from every
        // later write, vault-sync's own included (a reopened vault was not `install`ed).
        if let Some(vault) = self.vault.as_mut() {
            trash::install_sweep_hook(vault);
        }
        let stripped = self.expire_trash();
        self.vault_changed();
        self.screen = Screen::Main;
        self.unlock_failures = 0;
        self.clear_unlock_restore();
        self.unlock_count = self.unlock_count.wrapping_add(1);
        self.touch_activity();
        stripped
    }

    /// Lock (05 §3): the screen locks in this main-thread turn, and the vault's save (if
    /// dirty) and `SyncedVault::lock` run on a background task when there is a save to
    /// make (security review 2026-12-04 L-55, `locking.rs`). Clears selection and edit
    /// buffer, shows the unlock screen. Safe to call at any time, including while locked or
    /// while an unlock is in flight; a no-op while a lock's own task runs.
    pub fn lock(&mut self, cx: &mut Context<Self>) {
        self.lock_with(false, cx);
    }

    /// See the `content_version` field: bumped by every `vault_changed`.
    pub fn content_version(&self) -> u64 {
        self.content_version
    }

    /// Lock triggers so far ([`Self::lock`] calls, the no-ops included, and the system
    /// lock signals while "lock on sleep" is off: [`Self::clear_typed_passwords`]).
    pub fn lock_requests(&self) -> u64 {
        self.lock_requests
    }

    /// A system lock signal (sleep, screen lock, user switch) while "lock on sleep" is
    /// off: the unlock screen drops a typed but unsent password; nothing else changes.
    pub fn clear_typed_passwords(&mut self, cx: &mut Context<Self>) {
        self.lock_requests = self.lock_requests.wrapping_add(1);
        cx.notify();
    }

    /// [`Self::lock`]; `inline`: the save and `SyncedVault::lock` run here, before this
    /// returns (quit, where blocking is the point).
    fn lock_with(&mut self, inline: bool, cx: &mut Context<Self>) {
        // Counted first: the unlock screen drops a typed but unsent password on every
        // trigger, whether or not a session was open (findings 30/41).
        self.lock_requests = self.lock_requests.wrapping_add(1);
        cx.notify();
        if self.busy == Some(Busy::Locking) {
            return;
        }
        // A key replacement still re-sealing stops at its next blob; one in its final phase
        // finishes. Either way the task locks the vault when it returns (`rotation.rs`).
        self.cancel_replacement_for_lock();
        self.protect_toast = false;
        self.lock_gen = self.lock_gen.wrapping_add(1);
        // A file panel opened in this session closes with it (M-04). Its callback only
        // spawns, and the result is dropped by the `lock_gen` check.
        (self.icon_images.cancel_chooser)();
        self.abandon_qr_scan();
        // Overlays of the unlocked session go first, so a "could not save" toast set
        // below survives onto the unlock screen. A standing danger toast stays, without
        // what was appended to it (finding 76: an item title must not show while locked).
        self.keep_only_danger_toast();
        self.settings_open = false;
        self.close_backup_windows(cx);
        self.close_item_windows(cx);
        self.clear_attachments(cx);
        // Image icons added by an unsaved edit lose their references before the save.
        self.abandon_icon_adds(cx);
        self.clear_icon_images(cx);
        if self.vault.as_ref().is_some_and(SyncedVault::is_dirty) {
            self.expire_trash();
        }
        let was_locked = self.locked;
        self.lock_screen(was_locked, cx);
        // The vault last: saved and locked off the main thread when there is a save to
        // make, at once otherwise.
        self.lock_vault_now_or_in_background(inline, cx);
    }

    /// The session state of a lock: everything the screen shows of the unlocked vault goes
    /// in this turn, whatever the vault's save does after.
    fn lock_screen(&mut self, was_locked: bool, cx: &mut Context<Self>) {
        if !was_locked {
            self.touch.auto = TouchAuto::OnActivation;
        }
        self.unlocked_with_password_at = None;
        self.unlock_failures = 0;
        self.unlock_finish = None;
        self.locked = true;
        self.autosave = None;
        self.autosave_pending = false;
        // Format 5 package 6: what this Mac's changes became is said on the unlock card
        // (notice only, any trigger, auto-lock included), once the vault's lock reports it.
        if self.sync.key_mismatch {
            self.sync.locked_in_mismatch = true;
        }
        self.sync.key_mismatch = false;
        self.sync.key_mismatch_error = None;
        self.sync.key_mismatch_step = None;
        self.sync.mismatch_from = None;
        self.sync.key_rotated = false;
        self.sync.key_offer = false;
        self.sync.key_offer_error = None;
        self.sync.offers_dismissed.clear();
        self.sync.restore = None;
        self.sync.delete_confirm = None;
        self.sync.export_confirm = false;
        // The unlock card's restore flow closes, dropping a typed password (L-47).
        self.end_unlock_restore();
        self.reset_security_forms();
        self.clear_session();
        self.refresh_format();
        self.clear_our_clipboard();
        if self.screen == Screen::Main {
            self.screen = Screen::Unlock;
        }
        cx.notify();
    }

    /// Locks and forgets the current vault, then shows the choose-vault screen (⌘O).
    pub fn close_vault(&mut self, cx: &mut Context<Self>) {
        // A key replacement owns the vault until its task returns (`rotation.rs`).
        if self.refuse_while_replacing(cx) {
            return;
        }
        self.pending_unlock_toast = None;
        self.security.replacing = None;
        self.lock(cx);
        // While `vault_id` and `local` still name this vault: its save may have adopted a
        // password change (scan 2026-12-04 A).
        self.handle_queued_password_change(cx);
        self.forget_icon_drops();
        if let Some(vault) = self.vault.as_mut() {
            vault.stop_watching();
        }
        self.vault = None;
        self.sync_events = None;
        self.sync = SyncUi::default();
        self.sync_status = SyncStatus::Idle;
        self.vault_path = None;
        self.vault_id = None;
        self.local = None;
        self.touch = TouchUi {
            available: self.touch.available,
            ..TouchUi::default()
        };
        self.epoch = self.epoch.wrapping_add(1);
        self.busy = None;
        self.error = None;
        self.unlock_blocked = None;
        self.clear_unlock_restore();
        self.open_repair = None;
        self.screen = Screen::Choose;
        cx.notify();
    }

    /// ⌘O / File ▸ Open Vault, and File ▸ New Vault.
    /// Goes through the unsaved-changes guard; lock and quit do not.
    pub fn switch_vault(&mut self, intent: ChooseIntent, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.guard(Navigation::SwitchVault(intent), cx) {
            return;
        }
        // ⌘O on the idle choose screen itself makes its "⌘O" hint true (05 §2.1).
        // Only with the main window open: a request stored while it is closed would pop
        // the file panel when the next window appears.
        let intent = if intent == ChooseIntent::Home
            && self.screen == Screen::Choose
            && self.busy.is_none()
            && crate::actions::main_window(cx).is_some()
        {
            ChooseIntent::OpenFile
        } else {
            intent
        };
        self.close_vault(cx);
        self.choose_request = Some(intent);
        cx.notify();
    }

    /// The quit hook (every quit path): wait for background work, lock (saves pending
    /// edits), then record a password change that save adopted, before the process ends.
    pub fn quit(&mut self, cx: &mut Context<Self>) {
        // Our clipboard entry (and its `clipboard.json` record) goes before any wait: the
        // waits below can be long (a key replacement's final phase is unbounded) and the
        // clear timer needs this thread (security scan 2026-12-05, finding 56).
        self.clear_our_clipboard();
        // A CSV export or "Save decrypted copy" still writing stops before its rename and
        // removes its temp, even if the wait below gives up on it.
        self.plaintext_cancel()
            .store(true, std::sync::atomic::Ordering::SeqCst);
        #[cfg(test)]
        if let Some(probe) = self.on_quit_wait.as_mut() {
            probe();
        }
        // A lock's save already running is finished here, its result applied (L-55).
        self.finish_lock_task(true, cx);
        self.wait_for_background();
        // Inline: the save (or the Unsaved copy) is done before the process ends.
        self.lock_with(true, cx);
        self.handle_queued_password_change(cx);
    }

    /// Clears the pasteboard if it still holds our copy, removes the copy's record, and
    /// drops the clear timer and deadline (lock, quit).
    fn clear_our_clipboard(&mut self) {
        self.clipboard_clear = None;
        self.clipboard_deadline = None;
        self.clipboard.clear_if_ours();
    }

    /// Quit hook: block until in-flight background work (unlock, re-verify, restore) has
    /// returned, so its writes (re-verify saves the pending edits) reach the disk before
    /// the process exits. gpui gives async quit handlers only 200 ms, less than Argon2.
    pub fn wait_for_background(&mut self) {
        // A key replacement past its last Cancel point must not be cut short mid-switch:
        // wait for it however long its save takes. Earlier, it cancels at its next blob.
        let wait = self.quit_wait();
        if let Some(rx) = self.background_done.take() {
            // Disconnected (task gone) returns at once.
            match wait {
                rotation::QuitWait::Nothing => {}
                rotation::QuitWait::Bounded(d) => {
                    let _ = rx.recv_timeout(d);
                }
                rotation::QuitWait::Unbounded => {
                    let _ = rx.recv();
                }
            }
        }
    }

    /// Called once a second: auto-lock, clipboard clear, toast expiry, then sync events.
    /// `system_idle_secs` is `vault_macos::seconds_since_user_input()`.
    ///
    /// The lock (idle, sleep, post-wake) and the clipboard clear are decided before the
    /// sync poll: the poll runs on the main thread and can wait for iCloud downloads, and
    /// that wait must not delay a lock that is due (security review 2026-11-28 L-40).
    pub fn tick(&mut self, system_idle_secs: f64, cx: &mut Context<Self>) {
        let now = self.clock.now();
        let slept = self.last_tick.slept_until(now);
        self.last_tick = now;
        self.expire_clipboard_if_due(now);
        if self.should_auto_lock(system_idle_secs, now, slept) {
            self.lock(cx);
        }
        if self
            .toast
            .as_ref()
            .is_some_and(|t| !self.toast_held && t.shown_at.elapsed() >= t.ttl)
        {
            self.toast = None;
            cx.notify();
        }
        self.show_settings_reset_if_free(cx);
        self.poll_sync(cx);
        // Password scoring queued by a change no other path started (a merge above).
        self.kick_audit(cx);
    }

    /// Clears our copy if its deadline passed, sleep included (L-13).
    fn expire_clipboard_if_due(&mut self, now: Stamp) {
        if let Some(d) = self.clipboard_deadline
            && d.copied.elapsed(now) >= d.ttl
        {
            self.clipboard_deadline = None;
            self.clipboard.expire(d.generation);
        }
    }

    /// The clear timer for `generation` fired.
    pub(crate) fn clipboard_timer_fired(&mut self, generation: u64) {
        if self
            .clipboard_deadline
            .is_some_and(|d| d.generation == generation)
        {
            self.clipboard_deadline = None;
        }
        self.clipboard.expire(generation);
    }

    /// Remembers when the copy `generation` must be cleared.
    pub(crate) fn set_clipboard_deadline(&mut self, generation: u64, ttl: Duration) {
        self.clipboard_deadline = Some(ClipboardDeadline {
            generation,
            copied: self.clock.now(),
            ttl,
        });
    }

    /// The auto-lock limit while an unlocked vault is open and auto-lock is on.
    fn idle_limit(&self) -> Option<Duration> {
        // While a task holds the vault the frozen view is on screen: it locks like the
        // live one (review 2026-12-03).
        if self.locked || (self.vault.is_none() && self.frozen.is_none()) {
            return None;
        }
        self.settings
            .auto_lock_minutes
            .map(|m| Duration::from_secs(u64::from(m) * 60))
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

    /// Idle = time since the latest user input we know of: in-app input, or system-wide
    /// input (`system_idle_secs` ago) newer than that. Using another app keeps the vault
    /// unlocked. Idle time counts sleep ([`IdleClock`], L-13). After a sleep (`slept`),
    /// the stretch up to the wake is judged before any input that woke the Mac is taken
    /// in, so that input cannot rescue a vault whose limit passed during sleep.
    fn should_auto_lock(&mut self, system_idle_secs: f64, now: Stamp, slept: bool) -> bool {
        // Advanced on every tick, also while locked or with auto-lock off, so each step
        // stays one tick long.
        let idle = self.idle.advance(now);
        let Some(limit) = self.idle_limit() else {
            return false;
        };
        if slept && idle >= limit {
            return true;
        }
        if system_idle_secs.is_finite() && system_idle_secs >= 0.0 {
            self.idle
                .input(now, Duration::from_secs_f64(system_idle_secs.min(1e9)));
        }
        self.idle.advance(now) >= limit
    }

    fn install(&mut self, mut vault: SyncedVault, locked: bool) {
        trash::install_sweep_hook(&mut vault);
        self.sync_events = Some(vault.subscribe());
        self.vault_path = Some(vault.path().to_owned());
        self.vault_id = Some(vault.locked_summary().vault_id);
        self.local = None;
        // A lock line saved before a quit (review XA2), until the next unlock.
        self.sync.lock_notice = (self.vault_id)
            .and_then(|id| self.settings.lock_notices.get(&id))
            .map(|e| e.notice.text());
        // A vault installed unlocked (create, tests) claims its local state now (L-39).
        let session = local_of(&vault);
        self.vault = Some(vault);
        self.locked = locked;
        self.clear_session();
        self.abandon_qr_scan();
        self.attach_vault();
        self.claim_local(session, false);
        self.refresh_touch();
    }

    fn remember(&mut self, path: &Path) {
        persist::push_recent(&mut self.recent_vaults, path);
        self.legacy_recents.remove(path);
        if self.persist_recent {
            persist::save_recent(&self.recent_vaults);
        }
    }

    pub(crate) fn forget(&mut self, path: &Path) {
        self.recent_vaults.retain(|p| p != path);
        self.legacy_recents.remove(path);
        if self.persist_recent {
            persist::save_recent(&self.recent_vaults);
        }
    }
}

/// The pending clear of the last copy: its generation, when it was copied and after how
/// long it is cleared.
#[derive(Debug, Clone, Copy)]
struct ClipboardDeadline {
    generation: u64,
    copied: Stamp,
    ttl: Duration,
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

/// The first unlock after an unreadable settings.json was reset (scan 2026-12-04 C).
pub const SETTINGS_RESET: &str = "This Mac's saved settings could not be read and were reset. \
    Touch ID and the check for an older vault file start fresh.";

/// Toast after an unlock of a vault whose Argon2 costs are under the recommended floor
/// (security review 2026-11-26 L-20; `KdfParams::below_recommended`). It names
/// Re-calibrate: a password change keeps the header's costs (L-41).
pub const WEAK_KDF: &str = "This vault's encryption settings are below the recommended \
     minimum. Re-calibrate them in Settings \u{25b8} Security.";

/// Shown once after a password unlock moved a file below [`vault_core::FORMAT_VERSION`] to
/// the current format.
pub fn upgraded_message() -> String {
    format!("{} {}", upgraded_short(), local::TOUCH_ID_AGAIN)
}

/// [`upgraded_message`] in a session whose vault id's local state is another file's.
pub fn upgraded_short() -> String {
    format!("Vault upgraded to format {}.", vault_core::FORMAT_VERSION)
}

/// What the unlock thread's format upgrade did.
enum Upgrade {
    /// Upgraded and saved.
    Done,
    /// The save reported an error but the upgraded file is on disk: `vault` was re-read
    /// from it (so the app re-subscribes) and the upgrade counts as done.
    DoneReopened,
    /// Not saved. The in-memory upgrade was discarded: `vault` was re-read and re-unlocked
    /// from disk (`reopened`, so the app re-subscribes to it), or, when even that failed,
    /// locked. Touch ID is untouched; the next password unlock retries.
    Failed {
        error: String,
        /// `None`: re-opened from disk. `Some`: could not be, so the vault was locked.
        locked: Option<VaultLock>,
    },
}

/// What a password unlock's thread needs after `SyncedVault::unlock` succeeded.
pub(super) struct UnlockEnv {
    check: touch_id::TouchCheck,
    bio: Arc<dyn Biometrics>,
    device_id: Uuid,
    hooks: Arc<dyn vault_sync::CloudHooks>,
}

/// What a password unlock's thread did after `SyncedVault::unlock` succeeded.
pub(super) struct AfterUnlock {
    /// The file as opened, before the cleanup or upgrade below rewrite it (I-02).
    opened: Option<Freshness>,
    cleaned: Option<Result<(), String>>,
    upgraded: Option<Upgrade>,
    /// The header in memory is the one the password opened: no password change adopted
    /// from another Mac by the unlock's merges (L-57). `false` withholds the seal.
    proven: bool,
}

/// The format version of `vault` before an unlock or re-entry: the session's when unlocked,
/// otherwise the file's on disk now (a hint, for [`upgraded_by_sync`] only).
pub(super) fn format_before(vault: &SyncedVault) -> Option<u16> {
    match vault.vault() {
        Some(v) => Some(v.header().format_version),
        None => match vault.disk_format() {
            vault_sync::DiskFormat::Version(v) => Some(v),
            _ => None,
        },
    }
}

/// The thread half of every password unlock, right after `SyncedVault::unlock` succeeded
/// (the unlock, and the unlock-screen restore whose file opened after all, L-47). `before`:
/// [`format_before`] taken before the unlock.
pub(super) fn after_password_unlock(
    vault: &mut SyncedVault,
    password: &SecretString,
    env: &UnlockEnv,
    watch: &touch_seal::ProofWatch,
    before: Option<u16>,
) -> AfterUnlock {
    let proven = watch.holds(vault);
    let opened = vault.on_disk_freshness();
    // L-39: the vault just opened, judged against the stored Touch ID entry.
    let session = local_of(vault);
    // A stale Touch ID setup of this vault goes now, while the password is fresh (04 §2);
    // another file's setup is never touched.
    let cleaned = touch_id::clean_stale(vault, &*env.bio, &env.check, session);
    // A file below the current format moves to it now: it needs the password (only a
    // password unlock has it; a Touch ID unlock never upgrades).
    let unenroll = env.check.may_unenroll(session);
    let upgraded = upgrade_format(
        vault,
        password,
        &*env.bio,
        unenroll,
        env.device_id,
        env.hooks.clone(),
    )
    .or_else(|| upgraded_by_sync(vault, before, &*env.bio, &env.check));
    AfterUnlock {
        opened,
        cleaned,
        upgraded,
        proven,
    }
}

/// Runs on the unlock thread after a successful password unlock: when the file is older
/// than [`vault_core::FORMAT_VERSION`], `upgrade_format` (01 §9: re-wraps the password
/// slots, drops enclave slots), save, and this Mac's Touch ID Keychain item goes (it can
/// no longer open anything) unless `unenroll` is false: the Touch ID setup stored for this
/// vault id belongs to another file (L-39). `None` when the file is current.
///
/// A failed save must not leave the upgrade in memory, where the next edit's save would
/// write the new format without the Keychain cleanup, the policy reset or the toast: the
/// upgraded instance is dropped (dropping writes nothing) and the file is opened and
/// unlocked again with the password still in hand.
fn upgrade_format(
    vault: &mut SyncedVault,
    password: &SecretString,
    bio: &dyn Biometrics,
    unenroll: bool,
    device_id: Uuid,
    hooks: Arc<dyn vault_sync::CloudHooks>,
) -> Option<Upgrade> {
    let id = vault.vault().map(vault_core::UnlockedVault::vault_id);
    let h = hooks.clone();
    let e = match upgrade_format_then(vault, password, bio, unenroll, device_id, h, |_| Ok(())) {
        Ok(done) => return done,
        // Not reachable after an unlock with this password; a failed upgrade as before.
        Err(e) => e.to_string(),
    };
    let id = id?;
    Some(upgrade_failed(
        vault, password, bio, unenroll, id, device_id, hooks, e,
    ))
}

/// [`upgrade_format`] with `then` run on the upgraded vault before its one save (review
/// W3: Change Password, Re-calibrate and Rotate Key upgrade a session below the current
/// format first, with the password just typed, 01 §9). `Err`: the upgrade's own password
/// check refused and nothing changed. A refusal by `then` or a failed save discards the
/// upgrade and `then`'s change with it, as a failed save at an unlock does.
fn upgrade_format_then(
    vault: &mut SyncedVault,
    password: &SecretString,
    bio: &dyn Biometrics,
    unenroll: bool,
    device_id: Uuid,
    hooks: Arc<dyn vault_sync::CloudHooks>,
    then: impl FnOnce(&mut vault_core::UnlockedVault) -> Result<(), VaultError>,
) -> Result<Option<Upgrade>, VaultError> {
    let Some(v) = vault.vault() else {
        return Ok(None);
    };
    if v.header().format_version >= vault_core::FORMAT_VERSION {
        return Ok(None);
    }
    let vault_id = v.vault_id();
    // Core leaves the vault unchanged when the password unwraps no slot.
    if let Ok(Err(e)) = vault.edit(|v| v.upgrade_format(password, crate::text::now_millis())) {
        return Err(e);
    }
    let result = vault
        .edit(then)
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| error_text(&e)))
        .and_then(|()| vault.save().map_err(|e| e.to_string()));
    Ok(Some(match result {
        Ok(()) => upgrade_done(bio, unenroll, vault_id),
        Err(error) => upgrade_failed(
            vault, password, bio, unenroll, vault_id, device_id, hooks, error,
        ),
    }))
}

/// The upgrade in memory was not saved: the file on disk decides.
#[allow(clippy::too_many_arguments)]
fn upgrade_failed(
    vault: &mut SyncedVault,
    password: &SecretString,
    bio: &dyn Biometrics,
    unenroll: bool,
    vault_id: Uuid,
    device_id: Uuid,
    hooks: Arc<dyn vault_sync::CloudHooks>,
    error: String,
) -> Upgrade {
    let done = |bio: &dyn Biometrics| upgrade_done(bio, unenroll, vault_id);
    // A failed save does not say whether the file was replaced (a directory fsync can
    // fail after the rename): the file on disk decides.
    let reopened = SyncedVault::open(vault.path(), device_id, hooks)
        .and_then(|mut fresh| fresh.unlock(password).map(|()| fresh));
    match reopened {
        Ok(fresh) => {
            let landed = fresh
                .vault()
                .is_some_and(|v| v.header().format_version >= vault_core::FORMAT_VERSION);
            *vault = fresh;
            if landed {
                // The upgrade is on disk after all: finish it (Keychain, policy, toast).
                done(bio);
                return Upgrade::DoneReopened;
            }
            Upgrade::Failed {
                error,
                locked: None,
            }
        }
        // Cannot get back to the file's state: lock, so nothing upgraded is saved by a
        // later edit (the lock's unsaved snapshot goes to this Mac's backups folder, never
        // the file).
        Err(_) => Upgrade::Failed {
            error,
            locked: Some(lock_vault(vault)),
        },
    }
}

/// The thread half of every finished upgrade: core dropped every enclave slot, so this
/// Mac's Touch ID Keychain item goes, unless the setup stored for this vault id is another
/// file's (`unenroll` false, L-39). [`AppState::format_upgraded`] does the rest.
fn upgrade_done(bio: &dyn Biometrics, unenroll: bool, vault_id: Uuid) -> Upgrade {
    if unenroll && let Err(e) = bio.unenroll(vault_id) {
        eprintln!("vault: could not remove the Touch ID Keychain item: {e}");
    }
    Upgrade::Done
}

/// vault-sync moved the session to a newer format itself during an unlock or a key-mismatch
/// re-entry that succeeded (a merge across versions upgrades the older side, 03 §5 "Key
/// epoch"): the header lost its enclave slots as with [`upgrade_format`], so the same
/// follow-up runs (format 5 package 6). `before`: [`format_before`].
///
/// Review W1: a rise from the file's version is not proof that this Mac's enrolment went.
/// While the stored setup's enclave slot is still in the session header, this vault was
/// already at its version on this Mac (an upgrade drops every enclave slot) and nothing
/// happens. Otherwise only once the upgraded header is on disk (saved here if need be; a
/// failed save leaves everything for the next password unlock).
fn upgraded_by_sync(
    vault: &mut SyncedVault,
    before: Option<u16>,
    bio: &dyn Biometrics,
    check: &touch_id::TouchCheck,
) -> Option<Upgrade> {
    let v = vault.vault()?;
    let (version, vault_id) = (v.header().format_version, v.vault_id());
    if !before.is_some_and(|b| b < version) || check.slot_in(vault) {
        return None;
    }
    if vault.is_dirty() && vault.save().is_err() {
        return None;
    }
    let unenroll = check.may_unenroll(local_of(vault));
    Some(upgrade_done(bio, unenroll, vault_id))
}

impl AppState {
    /// `vault` is a new instance (re-opened from disk): its events and watcher, not the
    /// dropped one's.
    fn resubscribe(&mut self) {
        if let Some(vault) = self.vault.as_ref() {
            self.sync_events = Some(vault.subscribe());
            self.attach_vault();
        }
    }

    /// The unlock thread's format upgrade finished: on success forget this Mac's Touch ID
    /// setup (its slot is gone) and say so once; on failure only say so.
    fn format_upgraded(&mut self, result: Option<Upgrade>) {
        match result {
            None => {}
            Some(done @ (Upgrade::Done | Upgrade::DoneReopened)) => {
                if matches!(done, Upgrade::DoneReopened) {
                    self.resubscribe();
                }
                self.touch_rotated();
                // Another file's session has no Touch ID to enable (L-39).
                let message = if self.local_foreign() {
                    upgraded_short()
                } else {
                    upgraded_message()
                };
                self.set_toast(Toast {
                    keep: true,
                    ..Toast::window(message)
                });
            }
            Some(Upgrade::Failed { error, locked }) => {
                match locked {
                    None => self.resubscribe(),
                    Some(outcome) => {
                        // The session cannot go on: show it locked, like `lock` would.
                        // A panel of the session closes with it, as on `lock`.
                        (self.icon_images.cancel_chooser)();
                        self.keep_only_danger_toast();
                        self.report_lock(None, &outcome);
                        self.locked = true;
                        self.unlocked_with_password_at = None;
                        self.clear_session();
                        self.refresh_format();
                        if self.screen == Screen::Main {
                            self.screen = Screen::Unlock;
                        }
                    }
                }
                // Shown on the unlock screen when the session could not go on (L-53).
                self.set_toast(Toast::window(format!(
                    "Could not upgrade the vault format: {}",
                    sync::toast_detail(&error_text(&error))
                )));
            }
        }
    }
}

/// Shown when a chosen folder is not a vault package.
pub const NOT_A_PACKAGE: &str =
    "Not a vault package. Choose a “.vault” package that contains vault.bin.";

/// Shown for a vault in the pre-package single-file layout, which is not migrated.
pub const LEGACY_LAYOUT: &str = "This vault uses the old single-file layout; create a new vault.";

/// The entries of `recent` that are regular files (the old single-file layout).
fn legacy_files(recent: &[PathBuf]) -> HashSet<PathBuf> {
    recent.iter().filter(|p| p.is_file()).cloned().collect()
}

/// Opening refused a package entry that is a link, a folder or a special file (L-33). The
/// name comes from disk: cleaned and cut by `disk_name`.
pub fn damaged_entry_message(entry: &Path) -> String {
    format!(
        "This vault package has a damaged entry (\u{201c}{}\u{201d}) and cannot be opened yet.",
        disk_name(entry)
    )
}

/// User-facing text for a failed vault operation. Never contains secrets.
fn error_message(e: &SyncError) -> String {
    match e {
        SyncError::Vault(VaultError::WrongPassword) => "Wrong password. Try again.".into(),
        SyncError::Vault(VaultError::BadMagic) => "This file is not a vault.".into(),
        e if newer_version(e) => NEWER_VERSION.into(),
        e if older_version(e) => OLDER_VERSION.into(),
        SyncError::Vault(VaultError::UnsupportedVersion(_) | VaultError::Tampered(_)) => {
            DAMAGED.into()
        }
        // vault-sync reports the inner file when the package exists but has no vault.bin.
        SyncError::NoVault(p) if p.file_name().is_some_and(|n| n == VAULT_FILE_NAME) => {
            NOT_A_PACKAGE.into()
        }
        SyncError::NoVault(p) => format!("No vault at {}. Removed from recents.", disk_name(p)),
        SyncError::NotAPackage(_) => NOT_A_PACKAGE.into(),
        SyncError::AlreadyExists(p) => format!("{} already exists.", disk_name(p)),
        // `open` and `unlock` take the package's shared lock and wait for a writer.
        SyncError::SaveLockTimeout(_) => sync::SAVE_BUSY.into(),
        // 03 §5 "Key epoch": the next password to enter, in plain words (format 5 package 6).
        SyncError::SessionUpgraded => sync::ENTER_FILE_PASSWORD.into(),
        SyncError::StaleKeyEpoch { upgraded: false } => sync::ENTER_OWN_PASSWORD_FIRST.into(),
        SyncError::StaleKeyEpoch { upgraded: true } => sync::COULD_NOT_COMBINE.into(),
        // L-36: free text that can carry file names and file data.
        other => sync::error_text(other),
    }
}

/// Lock toast: unsaved edits went to an Unsaved backup, which is always in this Mac's
/// local backups folder (owner decision 2026-12-01; security review 2026-11-28 I-26).
pub const LOCK_KEPT: &str = "Unsaved changes were kept on this Mac (Settings \u{25b8} Sync & \
     Backup lists it as Unsaved edits).";
/// Lock toast (danger): unsaved edits could be neither saved nor backed up.
pub const LOCK_LOST: &str = "Could not save or back up your unsaved changes before locking.";

/// The toast for a lock. `save_error` is a failed save right before it; `outcome` is what
/// `SyncedVault::lock` did with unsaved edits (03 §8). Preservation is claimed only for
/// [`LockOutcome::Snapshotted`]; a clean lock after a good save shows nothing.
fn lock_toast(save_error: Option<&str>, outcome: &LockOutcome) -> Option<Toast> {
    // L-36: every caller's save error is cleaned here, whatever it passed; cut short for
    // the unlock screen the toast shows on (L-53).
    let save_error = save_error.map(|e| sync::toast_detail(&error_text(e)));
    match (outcome, save_error.as_deref()) {
        (LockOutcome::Snapshotted(_), None) => Some(Toast::window(LOCK_KEPT)),
        (LockOutcome::Snapshotted(_), Some(e)) => Some(Toast::window(format!(
            "Could not save before locking ({e}). {LOCK_KEPT}"
        ))),
        // Not transient: say why, so the user knows what to shrink before editing on.
        (LockOutcome::Unpreserved(SyncError::VaultTooLarge { bytes, cap }), _) => {
            Some(Toast::danger(format!(
                "{} Unsaved changes were not kept.",
                sync::vault_too_large_message(*bytes, *cap)
            )))
        }
        (LockOutcome::Unpreserved(_), _) => Some(Toast::danger(LOCK_LOST)),
        // Not expected (a failed save leaves the vault dirty); still say the save failed.
        (LockOutcome::Clean, Some(e)) => Some(Toast::window(format!(
            "Could not save before locking ({e})."
        ))),
        (LockOutcome::Clean, None) => None,
    }
}

/// What a `SyncedVault::lock` did.
pub(crate) struct VaultLock {
    pub outcome: LockOutcome,
    /// The session as the lock found it; `None` when none was open.
    pub keys: Option<KeysAtLock>,
}

/// The session against the file on disk at a lock (format 5 package 6, review C1).
#[derive(Clone, Copy, Debug)]
pub(crate) struct KeysAtLock {
    /// The session's `key_epoch` against the file's: `Greater` when this Mac holds the
    /// later vault key.
    pub later: std::cmp::Ordering,
    /// Unsaved edits.
    pub dirty: bool,
}

/// Locks `vault`.
pub(crate) fn lock_vault(vault: &mut SyncedVault) -> VaultLock {
    let keys = vault.vault().map(|v| KeysAtLock {
        later: v.key_epoch().cmp(&vault.disk_key_epoch()),
        dirty: vault.is_dirty(),
    });
    VaultLock {
        outcome: vault.lock(),
        keys,
    }
}

impl AppState {
    /// Shows [`lock_toast`] for a `SyncedVault::lock`, if there is one. The
    /// `SyncEvent::Error` vault-sync also emits for an Unpreserved lock must not replace
    /// the danger toast (see the event handler).
    pub(super) fn report_lock(&mut self, save_error: Option<&str>, lock: &VaultLock) {
        if let LockOutcome::Unpreserved(e) = &lock.outcome {
            eprintln!("vault: unsaved changes lost at lock: {e}");
        }
        if let Some(toast) = lock_toast(save_error, &lock.outcome) {
            self.set_toast(toast);
        }
        // A lock that began during a key mismatch, now that the session's lock is known.
        if let (true, Some(keys)) = (self.sync.locked_in_mismatch, lock.keys) {
            self.sync.locked_in_mismatch = false;
            self.set_lock_notice(sync::mismatch_lock_notice(keys, &lock.outcome));
        }
    }

    /// The unlock card's lock line (format 5 package 6), in memory and in settings.json for
    /// the open vault id (review XA2); `None` removes it.
    pub(super) fn set_lock_notice(&mut self, notice: Option<sync::LockNotice>) {
        self.sync.lock_notice = notice.map(sync::LockNotice::text);
        let Some(id) = self.vault_id else {
            return;
        };
        let entry = notice.map(|notice| {
            let mark = sync::LockNoticeMark { notice };
            match self.local {
                Some(owner) => Tagged::new(owner, mark),
                None => Tagged::unclaimed(mark),
            }
        });
        let stored = self.settings.lock_notices.get(&id).map(|e| e.notice);
        if stored != notice {
            match entry {
                Some(e) => self.settings.lock_notices.insert(id, e),
                None => self.settings.lock_notices.remove(&id),
            };
            self.save_policy();
        }
    }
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
#[path = "state/unlock_restore_tests.rs"]
mod unlock_restore_tests;
