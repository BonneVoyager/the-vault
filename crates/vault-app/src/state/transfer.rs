//! Settings ▸ Import / Export and File ▸ Import…/Export… (specs/05-ui.md §2.5).
//!
//! CSV export writes `vault_core::export_csv` bytes to a fresh 0600 temp file next to the
//! target and renames it over the target, behind a red confirm. CSV import maps columns with `CsvMapping::default()` and inserts
//! every row as a new login. 1PUX import inserts every item of a 1Password export. The
//! plaintext bytes stay in zeroizing wrappers.
//!
//! File I/O never runs on the main thread (security scan 2026-12-05 finding 31): the CSV
//! and 1PUX reads and parses, and the export's write, are background tasks; results that
//! arrive after a lock or vault switch are dropped.
//!
//! The export save panel starts in `~/Downloads`; a folder that syncs to a cloud provider
//! (`cloud::provider_label`, the create flow's hint) brings the red confirm back naming the
//! provider before anything is written (security review 2026-11-26 L-12).

use std::fs::{OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use gpui::Context;
use vault_core::import::import_1pux;
use vault_core::{CsvMapping, export_csv, import_csv};
#[cfg(test)]
use vault_core::{ExposeSecret as _, SecretVec};

use super::bounded_text::disk_name;
use super::edit::edit_result;
use super::sync::TRANSFER_TAB;
use super::{AppState, Busy, Outcome};
use crate::bounded_read::{MAX_1PUX_FILE_SIZE, MAX_IMPORT_FILE_SIZE, read_capped};
use crate::{cloud, plain_temps, text, ui};

/// A save-panel pick in a cloud-synced folder, waiting for the second red confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudExport {
    /// The pick, bound to its folder's identity when the panel answered (finding 53).
    target: plain_temps::ChosenTarget,
    /// "iCloud Drive", "Dropbox", … as the create flow's hint names it.
    pub provider: String,
    /// [`AppState::panel_session`] when the panel opened.
    session: (u64, u64),
}

/// Where the export save panel starts: `~/Downloads` (not `~/Documents`, which "Desktop &
/// Documents" often syncs to iCloud), else the home folder.
pub fn export_start_dir() -> PathBuf {
    dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// The cloud provider whose folder `path` (an export target) is in, by the create flow's
/// classification; `None` for a local folder.
pub fn export_provider(path: &Path) -> Option<String> {
    cloud::provider_label(path.parent().unwrap_or(path))
}

/// Toast when the export's folder is not the one chosen any more (findings 53/63).
pub const EXPORT_FOLDER_CHANGED: &str =
    "The chosen folder changed before the file was written. Nothing was exported.";

/// The extra line of the red export confirm for a cloud-synced target folder.
pub fn export_cloud_hint(provider: &str) -> String {
    format!(
        "This folder is in {provider}: the plain-text file will be uploaded and synced to \
         your other devices."
    )
}

/// Publishes `bytes` at `path` owner-read/write only, atomically.
///
/// The bytes go to a fresh 0600 sibling (`create_new`, so never through a planted link),
/// which is fsynced and renamed over `path`. An existing file is replaced, not rewritten:
/// descriptors already open on it keep seeing the old bytes. A symlink at `path` is
/// refused rather than followed; one planted after the check is replaced by `rename`
/// itself, never written through.
pub fn write_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io::Error::other("refusing to overwrite a symlink"));
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let tmp_path = plain_temps::temp_path(dir, plain_temps::EXPORT_PREFIX);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)?;
    // Ours from here: removed on every way out but the rename (I-20).
    let tmp = plain_temps::TempFile::new(tmp_path);
    let written = (|| {
        // The umask can only narrow the mode; set it anyway in case of odd ACL defaults.
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    drop(file);
    written?;
    std::fs::rename(tmp.path(), path)?;
    tmp.published();
    // Best effort: make the rename itself durable.
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// [`write_private`] for the CSV export, run on the background executor (finding 31):
/// into the folder `target` was chosen in, checked before the temp is created and again
/// before the rename (findings 53/63), and the temp's inherited ACL entries are stripped
/// before any plaintext goes in (findings 40/81). `Ok(false)`: `cancel` was set (a lock)
/// before the rename; nothing was published and the temp is gone.
fn write_export(
    target: &plain_temps::ChosenTarget,
    bytes: &[u8],
    cancel: &AtomicBool,
) -> io::Result<bool> {
    if cancel.load(Ordering::SeqCst) {
        return Ok(false);
    }
    let path = target.path();
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io::Error::other("refusing to overwrite a symlink"));
    }
    let mut temp = plain_temps::create_temp(target, plain_temps::EXPORT_PREFIX)?;
    let file = temp.file();
    file.set_permissions(Permissions::from_mode(0o600))?;
    // Dropping `temp` on a cancel empties and removes it.
    if !write_chunks(file, bytes, cancel)? {
        return Ok(false);
    }
    file.sync_all()?;
    if !temp.publish(target, cancel)? {
        return Ok(false);
    }
    // Best effort: make the rename itself durable.
    if let Ok(d) = std::fs::File::open(target.dir()) {
        let _ = d.sync_all();
    }
    Ok(true)
}

/// The piece of the export written between two looks at the cancel flag (security review
/// 2026-12-11 I-41): a lock stops the write within one chunk instead of after up to 64 MiB.
const EXPORT_CHUNK: usize = 1024 * 1024;

/// Writes `bytes` to `out` in [`EXPORT_CHUNK`] pieces, checking `cancel` before each.
/// `Ok(false)`: cancelled; the caller drops what was written.
fn write_chunks(out: &mut impl Write, bytes: &[u8], cancel: &AtomicBool) -> io::Result<bool> {
    for chunk in bytes.chunks(EXPORT_CHUNK) {
        if cancel.load(Ordering::SeqCst) {
            return Ok(false);
        }
        out.write_all(chunk)?;
        #[cfg(test)]
        AFTER_CHUNK.with(|h| {
            if let Some(hook) = h.borrow_mut().as_mut() {
                hook(chunk.len());
            }
        });
    }
    Ok(true)
}

#[cfg(test)]
type ChunkHook = Box<dyn FnMut(usize)>;

#[cfg(test)]
thread_local! {
    /// Called with each chunk's length after [`write_chunks`] wrote it.
    static AFTER_CHUNK: std::cell::RefCell<Option<ChunkHook>> =
        const { std::cell::RefCell::new(None) };
}

impl AppState {
    /// File ▸ Export…: open the Import / Export tab with the red confirm showing.
    pub fn request_export(&mut self, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.main_active() {
            return self.show_toast("Unlock the vault to export it", cx);
        }
        self.settings_tab = TRANSFER_TAB;
        self.settings_open = true;
        self.sync.export_confirm = true;
        self.sync.export_cloud = None;
        cx.notify();
    }

    /// Shows or hides the red confirm; either way a pending cloud pick is dropped (Cancel).
    pub fn set_export_confirm(&mut self, show: bool, cx: &mut Context<Self>) {
        self.sync.export_confirm = show && self.main_active();
        self.sync.export_cloud = None;
        cx.notify();
    }

    /// "Export" in the red confirm: native save panel, then [`Self::export_csv_to`].
    pub fn choose_export_path(&mut self, cx: &mut Context<Self>) {
        self.sync.export_confirm = false;
        self.sync.export_cloud = None;
        cx.notify();
        if !self.main_active() {
            return;
        }
        let name = format!("{}.csv", self.vault_name());
        let session = self.panel_session();
        // The native save panel, which a lock closes (finding 54); its answer only
        // schedules this update.
        let chooser = self.icon_images.save_chooser.clone();
        super::icon_images::open_save_panel(
            &chooser,
            &name,
            &export_start_dir(),
            cx,
            move |s, path, cx| {
                if let Some(path) = path
                    && s.panel_session() == session
                {
                    let provider = export_provider(&path);
                    s.export_picked(path, provider, cx);
                }
            },
        );
    }

    /// The save panel answered `path`, in `provider`'s folder or a local one (`None`). A
    /// local target is written now; a cloud one brings the red confirm back with
    /// [`export_cloud_hint`] and waits for [`Self::confirm_cloud_export`]. Returns whether
    /// the write started.
    pub fn export_picked(
        &mut self,
        path: PathBuf,
        provider: Option<String>,
        cx: &mut Context<Self>,
    ) -> bool {
        // The folder's identity as the panel answered (finding 53).
        let target = match plain_temps::ChosenTarget::capture(&path) {
            Ok(target) => target,
            Err(_) => {
                self.show_toast(EXPORT_FOLDER_CHANGED, cx);
                return false;
            }
        };
        let Some(provider) = provider else {
            return self.export_csv_to_target(target, cx);
        };
        if !self.main_active() {
            return false;
        }
        self.sync.export_cloud = Some(CloudExport {
            target,
            provider,
            session: self.panel_session(),
        });
        self.sync.export_confirm = true;
        cx.notify();
        false
    }

    /// "Export anyway" in the cloud-folder confirm. Nothing happens if the session it was
    /// picked in has ended (lock, vault switch). Returns whether the write started.
    pub fn confirm_cloud_export(&mut self, cx: &mut Context<Self>) -> bool {
        self.sync.export_confirm = false;
        let pending = self.sync.export_cloud.take();
        cx.notify();
        match pending {
            Some(p) if p.session == self.panel_session() && self.main_active() => {
                self.export_csv_to_target(p.target, cx)
            }
            _ => false,
        }
    }

    /// `(epoch, lock_gen)` when an import/export panel opens. The panels are modeless: a
    /// lock or vault switch meanwhile changes it, and the pick is then discarded so it
    /// never acts on a session other than the one it was opened for.
    fn panel_session(&self) -> (u64, u64) {
        (self.epoch, self.lock_gen)
    }

    /// Remembers the folder of a plaintext write to `target` for [`Self::sweep_plain_temps`]
    /// (I-20), in settings.json through its 0600 writer. The folder only.
    pub(super) fn remember_plain_dir(&mut self, target: &Path) {
        let Some(dir) = plain_temps::dir_of(target) else {
            return;
        };
        if plain_temps::remember(&mut self.settings.plain_temp_dirs, dir) {
            self.write_settings();
        }
    }

    /// Deletes stale plaintext temps in the remembered folders, off the main thread (a
    /// folder may be on a slow or absent volume). Launch and every unlock (I-20).
    pub fn sweep_plain_temps(&self, cx: &mut Context<Self>) {
        let dirs = self.settings.plain_temp_dirs.clone();
        if dirs.is_empty() {
            return;
        }
        cx.background_executor()
            .spawn(async move {
                let removed = plain_temps::sweep(&dirs, std::time::SystemTime::now());
                if removed > 0 {
                    eprintln!("vault: removed {removed} stale plaintext temp file(s)");
                }
            })
            .detach();
    }

    /// Writes every live item as CSV to `path` (mode 0600), its folder bound now. Returns
    /// whether the write started. Tests: the app binds the folder when the panel answers
    /// ([`Self::export_picked`]).
    #[cfg(test)]
    pub fn export_csv_to(&mut self, path: &Path, cx: &mut Context<Self>) -> bool {
        match plain_temps::ChosenTarget::capture(path) {
            Ok(target) => self.export_csv_to_target(target, cx),
            Err(_) => {
                self.show_toast(EXPORT_FOLDER_CHANGED, cx);
                false
            }
        }
    }

    /// [`Self::export_csv_to`] into a pick whose folder was bound when the panel answered.
    ///
    /// The CSV bytes are built here, from the vault in memory (no I/O; the vault stays on
    /// the main thread and the window stays live); writing and fsyncing them runs on the
    /// background executor (`Busy::Exporting`, finding 31), so a slow or stalled volume
    /// never delays the lock tick or the clipboard clear. The bytes are wiped when the task
    /// drops them. A lock (or vault close) meanwhile locks at once and sets the plaintext
    /// cancel flag: the write stops at its next check, before the rename at the latest,
    /// and publishes nothing (the temp is emptied and removed); its result is dropped
    /// without a toast.
    fn export_csv_to_target(
        &mut self,
        target: plain_temps::ChosenTarget,
        cx: &mut Context<Self>,
    ) -> bool {
        if self.main_active() && self.busy.is_some() {
            self.show_toast(super::rotation::BUSY_TOAST, cx);
            return false;
        }
        let Some(vault) = self.unlocked_vault().filter(|_| self.main_active()) else {
            self.show_toast("Unlock the vault to export it", cx);
            return false;
        };
        let count = vault.items().count();
        let bytes = export_csv(vault);
        // Before the temp exists, so a crash mid-write is swept at the next start (I-20).
        self.remember_plain_dir(target.path());
        let cancel = self.plaintext_cancel();
        self.run_bg_cx(
            Busy::Exporting,
            cx,
            move || {
                let written = write_export(&target, &bytes.0, &cancel);
                drop(bytes);
                (target, written)
            },
            move |s, (target, written), outcome, cx| {
                if outcome != Outcome::Fresh {
                    return;
                }
                match written {
                    Ok(true) => s.show_toast(
                        format!("Exported {count} items to {}", disk_name(target.path())),
                        cx,
                    ),
                    Ok(false) => {}
                    Err(e) if plain_temps::is_folder_changed(&e) => {
                        s.show_toast(EXPORT_FOLDER_CHANGED, cx)
                    }
                    Err(e) => s.show_toast(format!("Export failed: {}", super::error_text(&e)), cx),
                }
            },
        );
        true
    }

    /// File ▸ Import… and "Import CSV…": native open panel, then [`Self::import_csv_from`].
    pub fn choose_import_path(&mut self, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.main_active() {
            return self.show_toast("Unlock the vault to import into it", cx);
        }
        let session = self.panel_session();
        let task = ui::pick_path(false, "Import", cx);
        cx.spawn(async move |this, cx| {
            if let Some(path) = task.await {
                this.update(cx, |s, cx| {
                    if s.panel_session() == session {
                        s.import_csv_from(&path, cx);
                    }
                })
                .ok();
            }
        })
        .detach();
    }

    /// Inserts every row of the CSV at `path` as new items. A file over
    /// [`MAX_IMPORT_FILE_SIZE`] is refused before it is read. Reading and parsing run on
    /// the background executor (`Busy::Importing`, finding 31), like the 1PUX import; the
    /// items are committed (size check, insert, toast) on the main thread only if the
    /// session that started is still the one showing and unlocked.
    pub fn import_csv_from(&mut self, path: &Path, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.main_active() {
            return self.show_toast("Unlock the vault to import into it", cx);
        }
        if self.busy.is_some() {
            return self.show_toast(super::rotation::BUSY_TOAST, cx);
        }
        let path = path.to_owned();
        let (device, now) = (self.device_id, text::now_millis());
        self.run_bg_cx(
            Busy::Importing,
            cx,
            move || {
                // Wiped on drop, on every path out of here.
                let bytes = read_capped(&path, MAX_IMPORT_FILE_SIZE).map_err(|e| {
                    format!(
                        "Could not read {}: {}",
                        disk_name(&path),
                        super::error_text(&e)
                    )
                })?;
                import_csv(&bytes, &CsvMapping::default(), device, now)
                    .map_err(|e| format!("Import failed: {}", super::error_text(&e)))
            },
            move |s, result, outcome, cx| {
                if outcome != Outcome::Fresh || !s.main_active() {
                    return;
                }
                match result {
                    Ok(items) => {
                        s.insert_imported(items, now, cx);
                    }
                    Err(message) => s.show_toast(message, cx),
                }
            },
        );
    }

    /// File ▸ Import 1Password (1PUX)… and the Import / Export row: open panel, then
    /// [`Self::import_1pux_bytes`].
    pub fn choose_import_1pux(&mut self, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.main_active() {
            return self.show_toast("Unlock the vault to import into it", cx);
        }
        let session = self.panel_session();
        let task = ui::pick_path(false, "Import", cx);
        cx.spawn(async move |this, cx| {
            if let Some(path) = task.await {
                this.update(cx, |s, cx| {
                    if s.panel_session() != session {
                        return;
                    }
                    s.import_1pux_from(&path, cx);
                })
                .ok();
            }
        })
        .detach();
    }

    /// Reads the 1PUX at `path` (refused over [`MAX_1PUX_FILE_SIZE`] before anything is
    /// allocated; vault-core bounds the `export.data` entry it extracts) and parses it on the
    /// background executor (`Busy::Importing`): a 1 GiB read must
    /// not stall the UI. The items are inserted only if the session is still the one that
    /// started (not locked or closed meanwhile); a read or parse failure toasts.
    pub fn import_1pux_from(&mut self, path: &Path, cx: &mut Context<Self>) {
        if self.refuse_while_replacing(cx) {
            return;
        }
        if !self.main_active() {
            return self.show_toast("Unlock the vault to import into it", cx);
        }
        if self.busy.is_some() {
            return;
        }
        let path = path.to_owned();
        let (device, now) = (self.device_id, text::now_millis());
        self.run_bg_cx(
            Busy::Importing,
            cx,
            move || {
                // Wiped on drop, on every path out of here.
                let bytes = read_capped(&path, MAX_1PUX_FILE_SIZE).map_err(|e| {
                    format!(
                        "Could not read {}: {}",
                        disk_name(&path),
                        super::error_text(&e)
                    )
                })?;
                import_1pux(&bytes, device, now)
                    .map_err(|e| format!("Import failed: {}", super::error_text(&e)))
            },
            move |s, result, outcome, cx| {
                if outcome != Outcome::Fresh || !s.main_active() {
                    return;
                }
                match result {
                    Ok(items) => {
                        s.insert_imported(items, now, cx);
                    }
                    Err(message) => s.show_toast(message, cx),
                }
            },
        );
    }

    /// Inserts every item of a 1Password export (`.1pux`) already in memory. Returns how
    /// many. Errors are `ImportError::Malformed` texts, which never contain values. Tests
    /// only: the app path is [`Self::import_1pux_from`], which parses in the background.
    #[cfg(test)]
    pub fn import_1pux_bytes(&mut self, bytes: &SecretVec<u8>, cx: &mut Context<Self>) -> usize {
        if !self.main_active() {
            self.show_toast("Unlock the vault to import into it", cx);
            return 0;
        }
        let now = text::now_millis();
        match import_1pux(bytes.expose_secret(), self.device_id, now) {
            Ok(items) => self.insert_imported(items, now, cx),
            Err(e) => {
                self.show_toast(format!("Import failed: {}", super::error_text(&e)), cx);
                0
            }
        }
    }

    /// Inserts imported items as new items, autosaves and toasts the count. Refused whole,
    /// with nothing added, when the vault with them would be over vault-sync's file cap
    /// (security scan 2026-12-05 finding 13: it could then neither be saved nor kept as an
    /// Unsaved copy at lock, so later edits were lost).
    pub(super) fn insert_imported(
        &mut self,
        items: Vec<vault_core::Item>,
        now: vault_core::Millis,
        cx: &mut Context<Self>,
    ) -> usize {
        let count = items.len();
        if count == 0 {
            self.show_toast("No items found in that file", cx);
            return 0;
        }
        let Some(vault) = self.vault.as_mut() else {
            return 0;
        };
        // Measured at commit, on the vault as it is now (a merge may have changed it while a
        // 1PUX file was parsed): one encoding pass, no encryption.
        let cap = import_cap();
        let over = match vault.vault() {
            Some(live) => import_over_cap(live, &items, now, cap),
            None => return 0,
        };
        match over {
            Ok(false) => {}
            Ok(true) => {
                self.show_toast(import_too_large_message(cap), cx);
                return 0;
            }
            // What `insert` would panic on (an invalid item): said, nothing inserted.
            Err(e) => {
                self.show_toast(format!("Import failed: {}", super::error_text(&e)), cx);
                return 0;
            }
        }
        // 02: `try_insert`, not the panicking `insert`. The check above ran the same
        // validation under the same borrow, so a refusal here is not expected; if one came,
        // the items before it stay in (the vault is dirty) and the toast says it failed.
        let result = vault.edit(|v| {
            items
                .into_iter()
                .try_for_each(|item| v.try_insert(item, now).map(drop))
        });
        if let Err(e) = edit_result(result) {
            self.show_toast(format!("Import failed: {}", super::error_text(&e)), cx);
            return 0;
        }
        self.vault_changed();
        self.schedule_autosave(cx);
        let noun = if count == 1 { "item" } else { "items" };
        self.show_toast(format!("{count} {noun} imported"), cx);
        count
    }
}

/// The file cap an import is checked against: the one `save` enforces.
const IMPORT_CAP: u64 = vault_sync::MAX_VAULT_FILE_SIZE;

#[cfg(test)]
thread_local! {
    static CAP_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with the import cap set to `cap` on this thread (also used by the backup
/// viewer's copy tests).
#[cfg(test)]
pub(crate) fn with_import_cap<R>(cap: u64, f: impl FnOnce() -> R) -> R {
    CAP_OVERRIDE.with(|c| c.set(Some(cap)));
    let r = f();
    CAP_OVERRIDE.with(|c| c.set(None));
    r
}

/// [`IMPORT_CAP`], or a smaller one set by a test on this thread. Also the cap "Copy to
/// current vault" checks against (security review 2026-12-11 I-41).
pub(super) fn import_cap() -> u64 {
    #[cfg(test)]
    if let Some(cap) = CAP_OVERRIDE.with(std::cell::Cell::get) {
        return cap;
    }
    IMPORT_CAP
}

/// Whether `live` with `items` inserted at `now` would serialise to more than `cap` bytes,
/// the test `save` applies (security scan 2026-12-05 finding 13). Exact and crypto-free:
/// core's [`vault_core::UnlockedVault::serialized_len_with`] counts the bytes `serialize`
/// would write after `try_insert` of each item, encoding each item's plaintext once (the
/// vault's and the import's), without changing `live`. `Err`: the error `try_insert` would
/// give for an invalid item.
pub(super) fn import_over_cap(
    live: &vault_core::UnlockedVault,
    items: &[vault_core::Item],
    now: vault_core::Millis,
    cap: u64,
) -> Result<bool, vault_core::VaultError> {
    Ok(live.serialized_len_with(items, now)? as u64 > cap)
}

/// The toast for an import refused by [`import_over_cap`] (owner decision 2026-12-05), with the
/// cap in MiB as the save error states it.
pub fn import_too_large_message(cap: u64) -> String {
    format!(
        "This import would make the vault too large to save (limit {} MiB). Nothing was \
         imported.",
        cap_mib(cap)
    )
}

/// The cap in whole MiB, as the import and copy refusals state it (one figure for both).
pub(super) fn cap_mib(cap: u64) -> u64 {
    const MIB: u64 = 1024 * 1024;
    cap / MIB
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::Arc;

    use gpui::{AppContext as _, Entity, TestAppContext};
    use vault_core::{Field, FieldKind, Item, KdfParams, SecretString, Uuid};
    use vault_sync::{NoopHooks, SyncedVault};

    use super::*;

    fn unlocked_state(path: &Path, titles: &[&str], cx: &mut TestAppContext) -> Entity<AppState> {
        let mut vault = SyncedVault::create(
            path,
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| {
                for t in titles {
                    let mut item = Item::new(*t, device, 10);
                    item.fields = vec![Field::new(
                        "password",
                        FieldKind::Password,
                        SecretString::new(format!("{t}-pw")),
                        10,
                    )];
                    v.insert(item, 10);
                }
            })
            .unwrap();
        vault.save().unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, _| {
            s.install(vault, false);
            s.unlocked();
        });
        state
    }

    /// [`AppState::export_csv_to`] run to the end (the write is a background task).
    /// Returns whether it toasted success.
    fn export_now(state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext) -> bool {
        state.update(cx, |s, cx| s.export_csv_to(path, cx));
        cx.run_until_parked();
        toast_of(state, cx).starts_with("Exported ")
    }

    /// [`AppState::import_csv_from`] run to the end. Returns how many items it added.
    fn import_now(state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext) -> usize {
        let before = state.read_with(cx, |s, _| s.item_count());
        state.update(cx, |s, cx| s.import_csv_from(path, cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| s.item_count()) - before
    }

    fn toast_of(state: &Entity<AppState>, cx: &mut TestAppContext) -> String {
        state.read_with(cx, |s, _| {
            s.toast
                .as_ref()
                .map(|t| t.message.to_string())
                .unwrap_or_default()
        })
    }

    #[gpui::test]
    fn export_is_private_and_import_reads_it_back(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let source = unlocked_state(&dir.path().join("a.vault"), &["Known Title", "Other"], cx);
        let csv = dir.path().join("out.csv");
        // A pre-existing world-readable file is replaced by a fresh 0600 one.
        std::fs::write(&csv, "old").unwrap();
        std::fs::set_permissions(&csv, Permissions::from_mode(0o644)).unwrap();
        assert!(export_now(&source, &csv, cx));
        let mode = std::fs::metadata(&csv).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let text = std::fs::read_to_string(&csv).unwrap();
        // I-24: the columns the export warning lists, nothing else.
        assert_eq!(
            text.lines().next(),
            Some("title,username,password,url,notes,totp")
        );
        assert!(text.contains("Known Title"), "{text}");
        assert!(text.contains("Known Title-pw"));

        let target = unlocked_state(&dir.path().join("b.vault"), &["Existing"], cx);
        assert_eq!(import_now(&target, &csv, cx), 2);
        target.read_with(cx, |s, _| {
            assert_eq!(s.item_count(), 3);
            assert_eq!(s.counts.all, 3);
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "2 items imported"
            );
            assert!(s.vault.as_ref().unwrap().is_dirty(), "autosave pending");
        });
    }

    #[gpui::test]
    fn transfer_needs_an_unlocked_vault(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["x"], cx);
        let csv = dir.path().join("out.csv");
        state.update(cx, |s, cx| {
            s.lock(cx);
            assert!(!s.export_csv_to(&csv, cx));
            s.import_csv_from(&csv, cx);
            assert!(s.busy.is_none());
            s.request_export(cx);
            assert!(!s.settings_open);
        });
        assert!(!csv.exists());
    }

    fn onepux(items: serde_json::Value) -> Vec<u8> {
        use std::io::Write as _;
        let data = serde_json::json!({"accounts": [{"vaults": [{"attrs": {}, "items": items}]}]});
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default();
        w.start_file("export.attributes", opts).unwrap();
        w.write_all(b"{}").unwrap();
        w.start_file("export.data", opts).unwrap();
        w.write_all(data.to_string().as_bytes()).unwrap();
        w.finish().unwrap().into_inner()
    }

    #[gpui::test]
    fn onepux_import_inserts_items(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.vault");
        let state = unlocked_state(&path, &["Existing"], cx);
        let bytes = onepux(serde_json::json!([
            {"uuid": "a", "state": "active", "categoryUuid": "001",
             "details": {"loginFields": [
                 {"value": "alice", "name": "u", "fieldType": "T", "designation": "username"},
                 {"value": "s3cret", "name": "p", "fieldType": "P", "designation": "password"}]},
             "overview": {"title": "GitHub"}},
            {"uuid": "b", "state": "active", "categoryUuid": "003",
             "details": {"notesPlain": "note body"}, "overview": {"title": "My note"}}
        ]));
        state.update(cx, |s, cx| {
            assert_eq!(s.import_1pux_bytes(&SecretVec::new(bytes), cx), 2);
            assert_eq!(s.item_count(), 3);
            assert!(
                s.toast
                    .as_ref()
                    .unwrap()
                    .message
                    .contains("2 items imported")
            );
            assert!(s.vault.as_ref().unwrap().is_dirty(), "autosave scheduled");

            // A broken archive toasts the Malformed text and changes nothing.
            let junk = SecretVec::new(b"not a zip".to_vec());
            assert_eq!(s.import_1pux_bytes(&junk, cx), 0);
            let message = s.toast.as_ref().unwrap().message.to_string();
            assert!(message.contains("not a valid zip archive"), "{message}");
            assert_eq!(s.item_count(), 3);
        });
    }

    /// A CSV over 64 MiB and a 1PUX over 1 GiB are refused before they are read (sparse
    /// files, so the test allocates nothing); a 1PUX over 64 MiB is read and handed to the
    /// importer (here it is not a zip); a small 1PUX on disk still imports through the same
    /// path.
    #[gpui::test]
    fn imports_refuse_files_over_their_caps(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("t.vault"), &["Existing"], cx);
        for (name, len, expected) in [
            (
                "big.csv",
                MAX_IMPORT_FILE_SIZE + 1,
                "larger than the 64 MiB limit",
            ),
            (
                "big.1pux",
                MAX_1PUX_FILE_SIZE + 1,
                "larger than the 1 GiB limit",
            ),
            (
                "over64.1pux",
                MAX_IMPORT_FILE_SIZE + 1,
                "not a valid zip archive",
            ),
        ] {
            let path = dir.path().join(name);
            std::fs::File::create(&path).unwrap().set_len(len).unwrap();
            state.update(cx, |s, cx| {
                if name.ends_with(".csv") {
                    s.import_csv_from(&path, cx);
                } else {
                    s.import_1pux_from(&path, cx);
                }
                assert_eq!(s.busy, Some(Busy::Importing), "read in the background");
            });
            cx.run_until_parked();
            state.update(cx, |s, _| {
                assert_eq!(s.busy, None);
                let message = s.toast.as_ref().unwrap().message.to_string();
                assert!(message.contains(expected), "{name}: {message}");
                assert_eq!(s.item_count(), 1);
            });
        }
        let small = dir.path().join("small.1pux");
        std::fs::write(
            &small,
            onepux(serde_json::json!([
                {"uuid": "a", "state": "active", "categoryUuid": "003",
                 "details": {"notesPlain": "n"}, "overview": {"title": "Note"}}
            ])),
        )
        .unwrap();
        state.update(cx, |s, cx| s.import_1pux_from(&small, cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert_eq!(s.item_count(), 2);
            let message = s.toast.as_ref().unwrap().message.to_string();
            assert_eq!(message, "1 item imported");
        });
        // A lock while the read runs drops the result: nothing is inserted afterwards.
        state.update(cx, |s, cx| {
            s.import_1pux_from(&small, cx);
            s.lock(cx);
        });
        cx.run_until_parked();
        state.update(cx, |s, _| {
            assert_eq!(s.busy, None);
            assert!(s.locked);
            // A stale result that reached `insert_imported` would toast "imported" or
            // "Import failed" (the vault is locked).
            let toast = s.toast.as_ref().map(|t| t.message.to_string());
            assert!(
                !toast.as_deref().unwrap_or("").contains("mport"),
                "{toast:?}"
            );
        });
    }

    #[gpui::test]
    fn export_refuses_a_symlink(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["Known Title"], cx);
        let real = dir.path().join("real.txt");
        std::fs::write(&real, "keep").unwrap();
        let link = dir.path().join("out.csv");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(!export_now(&state, &link, cx));
        let message = toast_of(&state, cx);
        assert!(
            message.contains("refusing to overwrite a symlink"),
            "{message}"
        );
        assert_eq!(std::fs::read_to_string(&real).unwrap(), "keep");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // No temp file left behind either.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
    }

    #[gpui::test]
    fn export_replaces_the_target_atomically(cx: &mut TestAppContext) {
        use std::io::Read as _;
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["Known Title"], cx);
        let csv = dir.path().join("out.csv");
        std::fs::write(&csv, "old bytes").unwrap();
        let mut old = std::fs::File::open(&csv).unwrap();
        assert!(export_now(&state, &csv, cx));
        let mut seen = String::new();
        old.read_to_string(&mut seen).unwrap();
        assert_eq!(seen, "old bytes", "an open handle never sees the export");
        assert!(
            std::fs::read_to_string(&csv)
                .unwrap()
                .contains("Known Title-pw")
        );
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert!(
            !names.iter().any(|n| n.to_string_lossy().ends_with(".tmp")),
            "{names:?}"
        );
    }

    /// Locks and unlocks again: same vault, new session.
    fn relock(state: &Entity<AppState>, cx: &mut TestAppContext) {
        state.update(cx, |s, cx| {
            s.lock(cx);
            s.unlock(SecretString::new("pw".into()), cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| assert!(s.main_active()));
    }

    /// Closes the vault and opens another one at `path`.
    fn switch_vault(state: &Entity<AppState>, path: &Path, cx: &mut TestAppContext) {
        let other = SyncedVault::create(
            path,
            &SecretString::new("pw".into()),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        state.update(cx, |s, cx| {
            s.close_vault(cx);
            s.install(other, false);
            s.unlocked();
            assert!(s.main_active());
        });
    }

    #[gpui::test]
    fn export_panel_answered_after_lock_or_switch_writes_nothing(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["Known Title"], cx);
        let csv = dir.path().join("out.csv");
        let panel = fake_save_panel(&state, cx);
        // The panel's answer arrives late (a cancel that raced a click on Save).
        state.update(cx, |s, _| {
            s.icon_images.cancel_chooser = std::rc::Rc::new(|| {})
        });
        let answer = |path: &PathBuf, cx: &mut TestAppContext| {
            let (_, _, done) = panel.borrow_mut().take().expect("panel up");
            done(Some(path.clone()));
            cx.run_until_parked();
        };

        state.update(cx, |s, cx| s.choose_export_path(cx));
        relock(&state, cx);
        answer(&csv, cx);
        assert!(
            !csv.exists(),
            "lock while the panel was open voids the export"
        );

        state.update(cx, |s, cx| s.choose_export_path(cx));
        switch_vault(&state, &dir.path().join("b.vault"), cx);
        answer(&csv, cx);
        assert!(!csv.exists(), "a vault switch voids the export");

        // Control: an undisturbed panel exports.
        state.update(cx, |s, cx| s.choose_export_path(cx));
        answer(&csv, cx);
        assert!(csv.exists());
    }

    /// The panel "up" in [`fake_save_panel`]: suggested name, start folder, callback.
    type FakeSave = std::rc::Rc<
        std::cell::RefCell<Option<(String, Option<PathBuf>, Box<dyn FnOnce(Option<PathBuf>)>)>>,
    >;

    /// A fake save panel that stays up until the test answers; lock's cancel answers `None`.
    fn fake_save_panel(state: &Entity<AppState>, cx: &mut TestAppContext) -> FakeSave {
        let held: FakeSave = std::rc::Rc::default();
        let (h, h2) = (held.clone(), held.clone());
        state.update(cx, |s, _| {
            s.icon_images.save_chooser =
                std::rc::Rc::new(move |name: &str, dir: Option<&Path>, _: &str, done| {
                    if h.borrow().is_some() {
                        return false;
                    }
                    *h.borrow_mut() = Some((name.to_owned(), dir.map(Path::to_owned), done));
                    true
                });
            s.icon_images.cancel_chooser = std::rc::Rc::new(move || {
                let up = h2.borrow_mut().take();
                if let Some((_, _, done)) = up {
                    done(None);
                }
            });
        });
        held
    }

    /// Finding 54: lock closes the export's save panel too.
    #[gpui::test]
    fn lock_closes_the_export_panel(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["x"], cx);
        let panel = fake_save_panel(&state, cx);
        state.update(cx, |s, cx| s.choose_export_path(cx));
        assert!(panel.borrow().is_some());
        state.update(cx, |s, cx| s.lock(cx));
        assert!(panel.borrow().is_none(), "cancelled by the lock");
    }

    /// I-20: an export remembers its folder (only the folder) before writing, and the next
    /// unlock sweeps stale temps there; a failed rename leaves no temp behind.
    #[gpui::test]
    fn export_remembers_its_folder_and_unlock_sweeps_it(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["Known Title"], cx);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        assert!(export_now(&state, &out.join("v.csv"), cx));
        state.read_with(cx, |s, _| {
            assert_eq!(s.settings.plain_temp_dirs, std::slice::from_ref(&out))
        });

        // What a crash between create and rename leaves, old and fresh.
        let old = out.join(".vault-export-0badf00d.tmp");
        let fresh = out.join(".vault-save-0000beef.tmp");
        for p in [&old, &fresh] {
            std::fs::write(p, "plain").unwrap();
        }
        let aged = std::time::SystemTime::now() - plain_temps::STALE_AFTER * 2;
        std::fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(aged)
            .unwrap();
        relock(&state, cx);
        cx.run_until_parked();
        assert!(!old.exists(), "swept after the unlock");
        assert!(fresh.exists(), "a fresh temp may be a write in progress");
        assert!(out.join("v.csv").exists());

        // A target that is a folder: the rename fails, the temp goes with it.
        let blocked = out.join("blocked.csv");
        std::fs::create_dir(&blocked).unwrap();
        std::fs::write(blocked.join("keep"), "x").unwrap();
        assert!(!export_now(&state, &blocked, cx));
        let temps: Vec<_> = std::fs::read_dir(&out)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| plain_temps::is_own_temp(n))
            .collect();
        assert_eq!(temps, [fresh.file_name().unwrap()], "{temps:?}");
    }

    /// L-12: the save panel starts in ~/Downloads, never ~/Documents.
    #[gpui::test]
    fn export_panel_starts_in_downloads(cx: &mut TestAppContext) {
        let downloads = dirs::download_dir().expect("a Downloads folder");
        assert_eq!(export_start_dir(), downloads);
        assert_ne!(Some(export_start_dir()), dirs::document_dir());
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["x"], cx);
        let panel = fake_save_panel(&state, cx);
        state.update(cx, |s, cx| s.choose_export_path(cx));
        let (name, seen, _) = panel.borrow_mut().take().expect("panel up");
        assert_eq!(seen, Some(downloads));
        assert_eq!(name, "a.csv", "named after the vault");
    }

    /// L-12: the create flow's provider classification names cloud folders; the hint
    /// says where the plaintext goes.
    #[test]
    fn export_provider_names_cloud_folders_only() {
        let home = dirs::home_dir().unwrap();
        let icloud = home.join("Library/Mobile Documents/com~apple~CloudDocs/Vault.csv");
        assert_eq!(export_provider(&icloud).as_deref(), Some("iCloud Drive"));
        let dropbox = home.join("Library/CloudStorage/Dropbox/Vault.csv");
        assert_eq!(export_provider(&dropbox).as_deref(), Some("Dropbox"));
        let local = tempfile::tempdir().unwrap();
        assert_eq!(export_provider(&local.path().join("Vault.csv")), None);
        let hint = export_cloud_hint("iCloud Drive");
        assert!(hint.contains("in iCloud Drive"), "{hint}");
        assert!(hint.contains("plain-text"), "{hint}");
    }

    /// L-12: a cloud pick writes nothing until the second confirm, which names the
    /// provider; Cancel or a lock in between drops it.
    #[gpui::test]
    fn cloud_export_waits_for_the_second_confirm(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["Known Title"], cx);
        let csv = dir.path().join("out.csv");
        let pick = |s: &mut AppState, cx: &mut Context<AppState>| {
            s.export_picked(csv.clone(), Some("iCloud Drive".into()), cx)
        };
        state.update(cx, |s, cx| {
            assert!(!pick(s, cx));
            assert!(s.sync.export_confirm, "the red confirm is back");
            assert_eq!(
                s.sync.export_cloud.as_ref().map(|c| c.provider.as_str()),
                Some("iCloud Drive")
            );
            s.set_export_confirm(false, cx);
            assert!(s.sync.export_cloud.is_none(), "Cancel drops the pick");
            assert!(!s.confirm_cloud_export(cx));
        });
        assert!(!csv.exists());
        state.update(cx, |s, cx| assert!(!pick(s, cx)));
        relock(&state, cx);
        state.update(cx, |s, cx| assert!(!s.confirm_cloud_export(cx)));
        assert!(!csv.exists(), "a lock in between voids the pick");
        state.update(cx, |s, cx| {
            assert!(!pick(s, cx));
            assert!(s.confirm_cloud_export(cx));
            assert!(!s.sync.export_confirm && s.sync.export_cloud.is_none());
        });
        cx.run_until_parked();
        assert!(
            std::fs::read_to_string(&csv)
                .unwrap()
                .contains("Known Title")
        );
        // A local pick exports at once.
        let local = dir.path().join("local.csv");
        state.update(cx, |s, cx| {
            assert!(s.export_picked(local.clone(), None, cx))
        });
        cx.run_until_parked();
        assert!(local.exists());
    }

    /// Plaintext temps of ours in `dir`.
    fn own_temps(dir: &Path) -> usize {
        std::fs::read_dir(dir)
            .unwrap()
            .filter(|e| plain_temps::is_own_temp(&e.as_ref().unwrap().file_name()))
            .count()
    }

    /// Finding 31: the CSV read/parse and the export write run as background tasks. While
    /// one is paused the main thread has done no file I/O, a lock takes effect at once, a
    /// second transfer is refused, and the paused result is dropped: nothing imported, no
    /// file and no temp written, no toast.
    #[gpui::test]
    fn csv_transfers_run_off_the_main_thread_and_a_lock_drops_them(cx: &mut TestAppContext) {
        let pause = std::time::Duration::from_secs(5);
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["Known Title"], cx);
        let source = dir.path().join("in.csv");
        std::fs::write(&source, "title,username,password,url,notes,totp\nX,,,,,\n").unwrap();
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let csv = out.join("v.csv");

        // Import: deferred to the task; the busy guard refuses another transfer.
        state.update(cx, |s, cx| {
            s.fake_work_time = pause;
            s.import_csv_from(&source, cx);
            assert_eq!(s.busy, Some(Busy::Importing));
            assert_eq!(
                s.item_count(),
                1,
                "nothing read or parsed on the main thread"
            );
            assert!(!s.export_csv_to(&csv, cx));
            assert_eq!(toast_of_state(s), crate::state::rotation::BUSY_TOAST);
            s.toast = None;
            s.import_csv_from(&source, cx);
            assert_eq!(toast_of_state(s), crate::state::rotation::BUSY_TOAST);
            s.toast = None;
            s.lock(cx);
            assert!(s.locked, "the lock does not wait for the import");
        });
        cx.executor().advance_clock(pause * 2);
        cx.run_until_parked();
        state.update(cx, |s, cx| {
            assert!(s.busy.is_none() && s.toast.is_none(), "dropped silently");
            s.fake_work_time = std::time::Duration::ZERO;
            s.unlock(SecretString::new("pw".into()), cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| assert_eq!(s.item_count(), 1));

        // Export: same, and nothing is written in the folder.
        state.update(cx, |s, cx| {
            s.fake_work_time = pause;
            assert!(s.export_csv_to(&csv, cx));
            assert_eq!(s.busy, Some(Busy::Exporting));
            s.import_csv_from(&source, cx);
            assert_eq!(toast_of_state(s), crate::state::rotation::BUSY_TOAST);
            s.toast = None;
        });
        assert!(
            !csv.exists() && own_temps(&out) == 0,
            "no write on the main thread"
        );
        state.update(cx, |s, cx| {
            s.lock(cx);
            assert!(s.locked);
        });
        cx.executor().advance_clock(pause * 2);
        cx.run_until_parked();
        state.read_with(cx, |s, _| assert!(s.busy.is_none() && s.toast.is_none()));
        assert!(
            std::fs::read_dir(&out).unwrap().next().is_none(),
            "nothing written"
        );

        // Unpaused, both complete as before.
        state.update(cx, |s, cx| {
            s.fake_work_time = std::time::Duration::ZERO;
            s.unlock(SecretString::new("pw".into()), cx);
        });
        cx.run_until_parked();
        assert_eq!(import_now(&state, &source, cx), 1);
        assert_eq!(toast_of(&state, cx), "1 item imported");
        assert!(export_now(&state, &csv, cx));
        assert_eq!(toast_of(&state, cx), "Exported 2 items to v.csv");
    }

    /// A transfer that finishes after a lock started its save task leaves `Busy::Locking`
    /// alone: unlocking stays refused until the lock's save is done, then works.
    #[gpui::test]
    fn a_late_transfer_never_ends_the_locks_save(cx: &mut TestAppContext) {
        let secs = std::time::Duration::from_secs;
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["Known Title"], cx);
        let source = dir.path().join("in.csv");
        std::fs::write(&source, "title,username,password,url,notes,totp\nX,,,,,\n").unwrap();
        let csv = dir.path().join("out.csv");
        for export in [true, false] {
            state.update(cx, |s, cx| {
                s.lock_inline_for_tests = false;
                s.fake_work_time = secs(5);
                if export {
                    assert!(s.export_csv_to(&csv, cx));
                } else {
                    s.import_csv_from(&source, cx);
                }
                let vault = s.vault.as_mut().unwrap();
                let device = vault.device_id();
                vault
                    .edit(|v| {
                        v.insert(Item::new("Dirty", device, 20), 20);
                    })
                    .unwrap();
                // The lock's save outlasts the transfer.
                s.fake_work_time = secs(20);
                s.lock(cx);
                assert_eq!(s.busy, Some(Busy::Locking));
            });
            cx.executor().advance_clock(secs(6));
            cx.run_until_parked();
            state.update(cx, |s, cx| {
                assert_eq!(s.busy, Some(Busy::Locking), "export: {export}");
                s.fake_work_time = std::time::Duration::ZERO;
                s.unlock(SecretString::new("pw".into()), cx);
                assert!(s.locked && s.busy == Some(Busy::Locking), "unlock refused");
            });
            cx.executor().advance_clock(secs(30));
            cx.run_until_parked();
            state.update(cx, |s, cx| {
                assert_eq!(s.busy, None);
                s.unlock(SecretString::new("pw".into()), cx);
            });
            cx.run_until_parked();
            state.read_with(cx, |s, _| assert!(s.main_active()));
        }
        assert!(!csv.exists(), "the export was cancelled by the lock");
    }

    /// Quit sets the plaintext cancel flag before it waits for background work, so an
    /// export still writing publishes nothing and leaves no temp.
    #[gpui::test]
    fn quit_during_an_export_publishes_nothing(cx: &mut TestAppContext) {
        let pause = std::time::Duration::from_secs(5);
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["Known Title"], cx);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let csv = out.join("v.csv");
        state.update(cx, |s, cx| {
            s.fake_work_time = pause;
            assert!(s.export_csv_to(&csv, cx));
            let cancel = s.plaintext_cancel();
            s.on_quit_wait = Some(Box::new(move || {
                assert!(cancel.load(Ordering::SeqCst), "set before the wait");
            }));
            // The test executor cannot run the paused task inside the wait: skip it.
            s.background_done = None;
            s.quit(cx);
        });
        cx.executor().advance_clock(pause * 2);
        cx.run_until_parked();
        assert!(
            std::fs::read_dir(&out).unwrap().next().is_none(),
            "nothing written"
        );
    }

    /// A lock that lands after the export wrote its temp but before the rename publishes
    /// nothing: the temp is emptied and removed, no toast.
    #[gpui::test]
    fn lock_before_the_rename_publishes_no_export(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("a.vault"), &["Known Title"], cx);
        let out = dir.path().join("out");
        std::fs::create_dir(&out).unwrap();
        let csv = out.join("v.csv");
        // What `lock` sets (it cannot run inside the task's turn).
        let cancel = state.read_with(cx, |s, _| s.plaintext_cancel());
        plain_temps::test_hooks::before_publish({
            let out = out.clone();
            move || {
                assert_eq!(own_temps(&out), 1, "the temp is written");
                cancel.store(true, Ordering::SeqCst);
            }
        });
        assert!(!export_now(&state, &csv, cx));
        assert!(
            std::fs::read_dir(&out).unwrap().next().is_none(),
            "nothing left"
        );
        state.read_with(cx, |s, _| assert!(s.toast.is_none() && s.busy.is_none()));
    }

    /// I-41: a lock raised after the first chunk stops the export there: one chunk reached
    /// the temp, which is then emptied and removed; nothing is published.
    #[test]
    fn a_cancel_stops_the_export_within_one_chunk() {
        let dir = tempfile::tempdir().unwrap();
        let target = plain_temps::ChosenTarget::capture(&dir.path().join("v.csv")).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let written = std::rc::Rc::new(std::cell::Cell::new(0usize));
        AFTER_CHUNK.with(|h| {
            let (cancel, written, dir) = (cancel.clone(), written.clone(), dir.path().to_owned());
            *h.borrow_mut() = Some(Box::new(move |n| {
                written.set(written.get() + n);
                assert_eq!(own_temps(&dir), 1, "the temp is being written");
                cancel.store(true, Ordering::SeqCst);
            }));
        });
        let bytes = vec![b'x'; 3 * EXPORT_CHUNK + 5];
        let result = write_export(&target, &bytes, &cancel);
        AFTER_CHUNK.with(|h| h.borrow_mut().take());
        assert!(!result.unwrap(), "cancelled");
        assert_eq!(written.get(), EXPORT_CHUNK, "at most one chunk written");
        assert!(
            std::fs::read_dir(dir.path()).unwrap().next().is_none(),
            "temp removed, nothing published"
        );
    }

    /// Without a cancel every chunk is written, the last one short, and published whole.
    #[test]
    fn an_export_is_written_whole_in_chunks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("v.csv");
        let target = plain_temps::ChosenTarget::capture(&path).unwrap();
        let chunks = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        AFTER_CHUNK.with(|h| {
            let chunks = chunks.clone();
            *h.borrow_mut() = Some(Box::new(move |n| chunks.borrow_mut().push(n)));
        });
        let bytes: Vec<u8> = (0..2 * EXPORT_CHUNK + 7).map(|i| i as u8).collect();
        let result = write_export(&target, &bytes, &AtomicBool::new(false));
        AFTER_CHUNK.with(|h| h.borrow_mut().take());
        assert!(result.unwrap());
        assert_eq!(*chunks.borrow(), [EXPORT_CHUNK, EXPORT_CHUNK, 7]);
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
    }

    fn toast_of_state(s: &AppState) -> String {
        s.toast
            .as_ref()
            .map(|t| t.message.to_string())
            .unwrap_or_default()
    }

    /// Extended ACL entries on `path` (the numbered lines of `ls -led`).
    pub(crate) fn acl_entries(path: &Path) -> usize {
        let out = std::process::Command::new("/bin/ls")
            .arg("-led")
            .arg(path)
            .output()
            .unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .skip(1)
            .filter(|l| {
                l.trim_start()
                    .split_once(": ")
                    .is_some_and(|(n, _)| n.parse::<u32>().is_ok())
            })
            .count()
    }

    /// A folder whose ACL hands `everyone allow read` to every file created in it.
    pub(crate) fn inheriting_dir(root: &Path) -> PathBuf {
        let dir = root.join("shared");
        std::fs::create_dir(&dir).unwrap();
        let ok = std::process::Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,file_inherit"])
            .arg(&dir)
            .status()
            .unwrap()
            .success();
        assert!(ok, "chmod +a");
        dir
    }

    /// Findings 40/81: an export into a folder with an inheritable read grant carries no
    /// ACL entry; a strip that fails writes nothing and says only "Export failed".
    #[gpui::test]
    fn export_strips_inherited_acl_entries(cx: &mut TestAppContext) {
        let root = tempfile::tempdir().unwrap();
        let state = unlocked_state(&root.path().join("a.vault"), &["Known Title"], cx);
        let shared = inheriting_dir(root.path());
        let probe = shared.join("probe");
        std::fs::write(&probe, "x").unwrap();
        assert_eq!(acl_entries(&probe), 1, "the folder really hands one out");
        std::fs::remove_file(&probe).unwrap();

        let csv = shared.join("out.csv");
        plain_temps::test_hooks::take_marked();
        assert!(export_now(&state, &csv, cx));
        assert_eq!(acl_entries(&csv), 0);
        // L-61: the user's own export is not quarantined (only saved attachment copies).
        assert!(plain_temps::test_hooks::take_marked().is_empty());
        let mode = std::fs::metadata(&csv).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let failed = shared.join("failed.csv");
        {
            let _fail = plain_temps::test_hooks::fail_strip();
            assert!(!export_now(&state, &failed, cx));
            let message = toast_of(&state, cx);
            assert!(message.starts_with("Export failed: "), "{message}");
            assert!(!message.to_lowercase().contains("acl"), "{message}");
        }
        assert!(!failed.exists());
        let names: Vec<_> = std::fs::read_dir(&shared)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["out.csv"], "no temp left");
    }

    /// Findings 53/63: the folder is bound when the panel answers. Swapped for another
    /// folder or a symlink before "Export Anyway", or between the write and the rename,
    /// nothing reaches either folder and no plaintext temp stays behind.
    #[gpui::test]
    fn export_refuses_a_swapped_folder(cx: &mut TestAppContext) {
        let root = tempfile::tempdir().unwrap();
        let state = unlocked_state(&root.path().join("a.vault"), &["Known Title"], cx);
        let out = root.path().join("out");
        let moved = root.path().join("moved");
        let elsewhere = root.path().join("elsewhere");
        std::fs::create_dir(&out).unwrap();
        std::fs::create_dir(&elsewhere).unwrap();
        let csv = out.join("v.csv");
        let pick = |state: &Entity<AppState>, cx: &mut TestAppContext| {
            state.update(cx, |s, cx| {
                assert!(!s.export_picked(csv.clone(), Some("iCloud Drive".into()), cx))
            })
        };
        let refused = |state: &Entity<AppState>, cx: &mut TestAppContext| {
            state.update(cx, |s, cx| s.confirm_cloud_export(cx));
            cx.run_until_parked();
            assert_eq!(toast_of(state, cx), EXPORT_FOLDER_CHANGED);
        };
        let empty = |dir: &Path| std::fs::read_dir(dir).unwrap().count() == 0;

        // Another folder at the path.
        pick(&state, cx);
        std::fs::rename(&out, &moved).unwrap();
        std::fs::create_dir(&out).unwrap();
        refused(&state, cx);
        assert!(empty(&out) && empty(&moved));

        // A symlink at the path.
        std::fs::remove_dir(&out).unwrap();
        std::fs::rename(&moved, &out).unwrap();
        pick(&state, cx);
        std::fs::rename(&out, &moved).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &out).unwrap();
        refused(&state, cx);
        assert!(empty(&elsewhere) && empty(&moved));
        std::fs::remove_file(&out).unwrap();
        std::fs::rename(&moved, &out).unwrap();

        // Swapped after the write, before the rename: the temp (now in the moved folder)
        // is emptied through its handle; the path no longer reaches it.
        plain_temps::test_hooks::before_publish({
            let (out, moved) = (out.clone(), moved.clone());
            move || {
                std::fs::rename(&out, &moved).unwrap();
                std::fs::create_dir(&out).unwrap();
            }
        });
        state.update(cx, |s, cx| s.export_picked(csv.clone(), None, cx));
        cx.run_until_parked();
        assert_eq!(toast_of(&state, cx), EXPORT_FOLDER_CHANGED);
        assert!(empty(&out));
        for e in std::fs::read_dir(&moved).unwrap() {
            let e = e.unwrap();
            assert!(plain_temps::is_own_temp(&e.file_name()));
            assert_eq!(e.metadata().unwrap().len(), 0, "no plaintext left");
        }

        // Control: an unchanged folder still exports, through the second confirm too.
        let target = out.join("v.csv");
        state.update(cx, |s, cx| {
            assert!(!s.export_picked(target.clone(), Some("iCloud Drive".into()), cx));
            assert!(s.confirm_cloud_export(cx));
        });
        cx.run_until_parked();
        assert!(target.exists());
    }

    #[gpui::test]
    fn import_panels_answered_after_lock_or_switch_import_nothing(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let source = unlocked_state(&dir.path().join("src.vault"), &["One", "Two"], cx);
        let csv = dir.path().join("in.csv");
        assert!(export_now(&source, &csv, cx));
        let pux = dir.path().join("in.1pux");
        std::fs::write(
            &pux,
            onepux(serde_json::json!([
                {"uuid": "a", "state": "active", "categoryUuid": "003",
                 "details": {"notesPlain": "n"}, "overview": {"title": "Note"}}
            ])),
        )
        .unwrap();

        let state = unlocked_state(&dir.path().join("a.vault"), &["Existing"], cx);
        let pick = |path: &Path, cx: &mut TestAppContext| {
            let path = path.to_path_buf();
            cx.simulate_path_prompt_response(move |_| Some(vec![path]));
            cx.run_until_parked();
        };
        type Choose = fn(&mut AppState, &mut Context<AppState>);
        let panels: [(Choose, &Path); 2] = [
            (AppState::choose_import_path, &csv),
            (AppState::choose_import_1pux, &pux),
        ];
        for (choose, file) in panels {
            state.update(cx, choose);
            relock(&state, cx);
            pick(file, cx);
            state.read_with(cx, |s, _| assert_eq!(s.item_count(), 1, "after lock"));
        }

        switch_vault(&state, &dir.path().join("b.vault"), cx);
        for (i, (choose, file)) in panels.into_iter().enumerate() {
            state.update(cx, choose);
            switch_vault(&state, &dir.path().join(format!("c{i}.vault")), cx);
            pick(file, cx);
            state.read_with(cx, |s, _| assert_eq!(s.item_count(), 0, "after switch"));
        }

        // Control: an undisturbed panel imports.
        state.update(cx, |s, cx| s.choose_import_path(cx));
        pick(&csv, cx);
        state.read_with(cx, |s, _| assert_eq!(s.item_count(), 2));
    }

    // ---- Finding 13: an import may not take the vault past the file cap ----

    /// The cap these tests run at (the production cap is checked separately): a vault near
    /// it stays small enough for a debug build.
    const CAP: u64 = 1024 * 1024;

    /// Runs `f` with the import cap set to [`CAP`] on this thread.
    fn at_small_cap<R>(f: impl FnOnce() -> R) -> R {
        with_import_cap(CAP, f)
    }

    /// An unlocked state whose saved vault is about 200 KiB under [`CAP`] (one big note),
    /// plus an unsaved edit pending.
    fn nearly_full(path: &Path, cx: &mut TestAppContext) -> Entity<AppState> {
        let state = unlocked_state(path, &["Existing"], cx);
        state.update(cx, |s, _| {
            let vault = s.vault.as_mut().unwrap();
            vault
                .edit(|v| {
                    let mut item = Item::new("Big", Uuid::nil(), 20);
                    item.fields = vec![Field::new(
                        "notes",
                        FieldKind::Notes,
                        SecretString::new("n".repeat((CAP - 200 * 1024) as usize)),
                        20,
                    )];
                    v.insert(item, 20);
                })
                .unwrap();
            vault.save().unwrap();
            vault
                .edit(|v| {
                    let id = v.items().find(|i| i.title == "Existing").unwrap().id;
                    v.update(id, 30, |i| i.title = "Existing, edited".into())
                })
                .unwrap()
                .unwrap();
        });
        state
    }

    /// Ids and stamps of every item, and the dirty flag.
    fn snapshot(state: &Entity<AppState>, cx: &mut TestAppContext) -> (Vec<(Uuid, u64)>, bool) {
        state.read_with(cx, |s, _| {
            let v = s.vault.as_ref().unwrap();
            let mut items: Vec<(Uuid, u64)> = v
                .vault()
                .unwrap()
                .items_including_deleted()
                .map(|i| (i.id, i.modified_at))
                .collect();
            items.sort();
            (items, v.is_dirty())
        })
    }

    fn csv_row(notes_len: usize) -> String {
        format!(
            "title,username,password,url,notes,totp\nImported,u,p,,{},\n",
            "x".repeat(notes_len)
        )
    }

    fn csv_items(notes_len: usize) -> Vec<vault_core::Item> {
        import_csv(
            csv_row(notes_len).as_bytes(),
            &CsvMapping::default(),
            Uuid::nil(),
            text::now_millis(),
        )
        .unwrap()
    }

    /// The serialised size of the open vault with `items` added, as the check measures it;
    /// `serialize` agrees with it (asserted on the open vault itself).
    fn size_with(
        state: &Entity<AppState>,
        items: &[vault_core::Item],
        cx: &mut TestAppContext,
    ) -> u64 {
        state.read_with(cx, |s, _| {
            let live = s.vault.as_ref().unwrap().vault().unwrap();
            assert_eq!(live.serialized_len(), live.serialize().len());
            live.serialized_len_with(items, text::now_millis()).unwrap() as u64
        })
    }

    fn assert_refused(
        state: &Entity<AppState>,
        before: &(Vec<(Uuid, u64)>, bool),
        cx: &mut TestAppContext,
    ) {
        assert_eq!(
            &snapshot(state, cx),
            before,
            "the vault is exactly as before"
        );
        state.read_with(cx, |s, _| {
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                import_too_large_message(CAP)
            );
        });
        // The edit made before the import still saves.
        state.update(cx, |s, _| s.vault.as_mut().unwrap().save().unwrap());
    }

    /// The approved text, and the production check uses the cap `save` enforces.
    #[test]
    fn production_cap_and_text() {
        assert_eq!(import_cap(), vault_sync::MAX_VAULT_FILE_SIZE);
        assert_eq!(
            import_too_large_message(vault_sync::MAX_VAULT_FILE_SIZE),
            "This import would make the vault too large to save (limit 64 MiB). Nothing was \
             imported."
        );
    }

    /// The measurement is exact: inserting what it measured serialises to that length.
    #[gpui::test]
    fn measurement_matches_the_serialised_vault(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = unlocked_state(&dir.path().join("t.vault"), &["Existing"], cx);
        let items = csv_items(5000);
        let now = text::now_millis();
        let measured = state.read_with(cx, |s, _| {
            let live = s.vault.as_ref().unwrap().vault().unwrap();
            live.serialized_len_with(&items, now).unwrap()
        });
        state.update(cx, |s, _| {
            s.vault
                .as_mut()
                .unwrap()
                .edit(|v| {
                    for item in items {
                        v.insert(item, now);
                    }
                })
                .unwrap();
            let len = s.vault.as_ref().unwrap().vault().unwrap().serialize().len();
            assert_eq!(len, measured);
        });
    }

    /// CSV: a row whose notes take the vault 32 bytes over the cap is refused whole, the
    /// vault untouched (items, stamps, the pending edit); one 32 bytes under it is imported
    /// and saves.
    #[gpui::test]
    fn csv_import_over_the_cap_is_refused_and_just_under_succeeds(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = nearly_full(&dir.path().join("t.vault"), cx);
        // The notes length that lands 32 bytes under the cap (same length classes).
        let probe = 100_000;
        let base = size_with(&state, &csv_items(probe), cx);
        let under = probe + (CAP - base) as usize - 32;
        let fits = size_with(&state, &csv_items(under), cx);
        assert!(fits <= CAP && fits > CAP - 64, "{fits}");
        let over = under + 64;
        let too_big = size_with(&state, &csv_items(over), cx);
        assert!(too_big > CAP && too_big <= CAP + 64, "{too_big}");

        let csv = dir.path().join("over.csv");
        std::fs::write(&csv, csv_row(over)).unwrap();
        let before = snapshot(&state, cx);
        assert!(before.1, "an edit is pending");
        let n = at_small_cap(|| import_now(&state, &csv, cx));
        assert_eq!(n, 0);
        assert_refused(&state, &before, cx);

        let csv = dir.path().join("under.csv");
        std::fs::write(&csv, csv_row(under)).unwrap();
        let n = at_small_cap(|| import_now(&state, &csv, cx));
        assert_eq!(n, 1);
        state.update(cx, |s, _| {
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "1 item imported"
            );
            let vault = s.vault.as_mut().unwrap();
            vault.save().unwrap();
            assert!(vault.vault().unwrap().serialize().len() as u64 <= CAP);
        });
    }

    /// 1PUX: the same refusal through the 1Password path.
    #[gpui::test]
    fn onepux_import_over_the_cap_is_refused(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let state = nearly_full(&dir.path().join("t.vault"), cx);
        let bytes = onepux(serde_json::json!([
            {"uuid": "a", "state": "active", "categoryUuid": "003",
             "details": {"notesPlain": "y".repeat(300 * 1024)},
             "overview": {"title": "Huge note"}}
        ]));
        let before = snapshot(&state, cx);
        let n = at_small_cap(|| {
            state.update(cx, |s, cx| s.import_1pux_bytes(&SecretVec::new(bytes), cx))
        });
        assert_eq!(n, 0);
        assert_refused(&state, &before, cx);
    }
}
