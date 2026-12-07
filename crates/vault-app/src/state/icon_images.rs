//! Custom image icons (specs/05-ui.md §2.3 "Item icon picker"): the decoded-image cache
//! and the "Drop or choose image…" / drop flow.
//!
//! **Cache.** Each image icon's blob is decrypted and decoded once per unlock into a gpui
//! `RenderImage`, keyed by attachment id. `vault_changed` marks the cache for a rescan,
//! which the main screen runs on its next render ([`AppState::load_icon_images`]): ids no
//! item uses any more are dropped (and their images leave the sprite atlas), new ones whose
//! blob is on disk are decoded on the background executor. A blob that is not downloaded
//! or missing is not fetched; the tile shows the automatic icon until a later rescan finds
//! it. Stored blobs are decoded by `icon_image::decode_stored` (at most 256 KB and 256 px
//! per side, decoded under `image` limits, then handed to gpui as pixels). A blob that is
//! larger, unreadable or undecodable is not cached; its id is remembered as rejected for
//! the rest of the unlock and the tile shows the automatic icon, until vault-sync reports
//! that blobs in the package changed (`SyncEvent::AttachmentsChanged`: one arrived,
//! downloaded, was renamed into place or removed). That event
//! ([`AppState::icon_blobs_changed`]) marks the cache for a rescan without touching the
//! vault, the selection or an edit, and forgets the rejected ids, so a blob that was
//! missing or caught half-written when the item arrived is tried again; images already
//! decoded are kept as they are (a blob's id names its content). The cache holds at most
//! [`ICON_CACHE_CAP`] images; inserting past that evicts the least recently drawn one, and
//! a rescan never decodes into a full cache (so a vault with more image icons than that
//! does not thrash: the rest show the automatic icon). Lock and vault switch empty it.
//!
//! **Adding.** The chosen file is checked, scaled and re-encoded (`crate::icon_image`) and
//! sealed through the ordinary attachment-add path (`AttachmentStore::add`, the same
//! `run_bg` task shape as "Add file…"), so the reference is on the stored item at once,
//! while `icon` changes only in the edit buffer. The buffer remembers the ids it added.
//! Save writes the icon and, in the same vault edit, removes the references the item no
//! longer uses: the previous image (replace, or a switch to Automatic, a symbol or a
//! colour) and images added and replaced again in this edit. Cancel, a guard that ends the
//! edit, and lock remove the references this edit added, exactly like an add whose result
//! arrives after a lock: the reference goes and the sealed blob stays on disk until vault-
//! sync's orphan cleanup deletes it (24 h after its mtime, once no item references it).
//! When the vault is inside a background task at that moment, the removals are queued
//! and done as soon as it is back.

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use gpui::{Context, RenderImage};
use vault_core::Uuid;
use vault_sync::AttachmentState;

use super::{AppState, Busy, Mode, Outcome};
use crate::icon::{self, PickerCell, PickerCursor};
use crate::icon_image::{self, Refusal};
use crate::text;

/// Most decoded icon images kept (128 px RGBA is 64 KB, so about 8 MB).
pub const ICON_CACHE_CAP: usize = 128;

#[derive(Clone)]
enum Entry {
    /// Decrypting and decoding on the background executor.
    Loading,
    Ready(Arc<RenderImage>),
}

struct Cached {
    entry: Entry,
    /// `IconImages::clock` when last drawn (or inserted): the LRU order.
    used: Cell<u64>,
}

/// Decoded image icons of the unlocked vault and the references waiting to be dropped.
pub struct IconImages {
    entries: HashMap<Uuid, Cached>,
    /// Ids whose blob was too large, unreadable or undecodable this unlock: not cached,
    /// not retried until the next unlock or the next `AttachmentsChanged`.
    rejected: HashSet<Uuid>,
    /// Bumped by each `AttachmentsChanged`. A decode that fails after the blobs changed
    /// under it is not rejected but tried again at the next scan (it may have read a blob
    /// the provider was still writing).
    blob_changes: u64,
    /// Use counter for the LRU order (bumped by drawing, through `&self`).
    clock: Cell<u64>,
    /// Most entries kept ([`ICON_CACHE_CAP`]; tests lower it).
    pub(crate) cap: usize,
    /// Bumped by `clear`; a decode started under an older ticket is dropped.
    ticket: u64,
    /// The vault changed since the last scan.
    dirty: bool,
    /// `(item, attachment)` references to remove once the vault is back from a task.
    pub(super) drops: Vec<(Uuid, Uuid)>,
    /// Blob decodes started (tests count them).
    pub(crate) decodes: usize,
    /// The file panel ("Drop or choose image…", "Scan QR from image…"); tests swap in a
    /// fake.
    pub(crate) chooser: FileChooser,
    /// The save panel ("Save decrypted copy…", the CSV export), sharing the open panel's
    /// slot and its cancel; tests swap in a fake.
    pub(crate) save_chooser: SaveChooser,
    /// Closes the panel (open or save) if one is up (called on lock); tests swap in a fake.
    pub(crate) cancel_chooser: std::rc::Rc<dyn Fn()>,
    /// The panel is up: a second click must not open another.
    pub(crate) choosing: bool,
}

/// Shows a file panel limited to `extensions` with confirm button `prompt` and returns at
/// once; when it closes, the callback gets the chosen path (`None` on cancel), possibly
/// synchronously inside [`IconImages::cancel_chooser`]. Returns false, never calling the
/// callback, when no panel was shown (one is already up, or off macOS). Never a modal loop:
/// one entered from a gpui task holds every other task, the auto-lock tick included (M-04).
pub type FileChooser = std::rc::Rc<dyn Fn(&[&str], &str, Box<dyn FnOnce(Option<PathBuf>)>) -> bool>;

/// Shows the native save panel with a suggested leaf name (see
/// [`crate::text::suggested_file_name`]), an optional start folder and confirm button
/// `prompt`, and returns at once, like [`FileChooser`]: the callback gets the path (`None`
/// on cancel), possibly synchronously inside [`IconImages::cancel_chooser`]; false, never
/// calling it, when no panel was shown (one of ours is up, or off macOS).
pub type SaveChooser =
    std::rc::Rc<dyn Fn(&str, Option<&Path>, &str, Box<dyn FnOnce(Option<PathBuf>)>) -> bool>;

fn native_save_chooser() -> SaveChooser {
    // Refuses off macOS: vault_macos::choose_save_path_async returns false there.
    std::rc::Rc::new(|name: &str, dir: Option<&Path>, prompt: &str, done| {
        vault_macos::choose_save_path_async(name, dir, prompt, done)
    })
}

/// [`open_chooser`] for the save panel: `then` runs in a later update of `this`.
pub(crate) fn open_save_panel<T: 'static>(
    chooser: &SaveChooser,
    name: &str,
    dir: &Path,
    cx: &mut Context<T>,
    then: impl FnOnce(&mut T, Option<PathBuf>, &mut Context<T>) + 'static,
) -> bool {
    let this = cx.weak_entity();
    let async_cx = cx.to_async();
    chooser(
        &crate::text::suggested_file_name(name),
        Some(dir),
        "Save",
        Box::new(move |path| {
            async_cx
                .spawn(async move |cx| {
                    this.update(cx, |this, cx| then(this, path, cx)).ok();
                })
                .detach();
        }),
    )
}

/// Extensions "Drop or choose image…" accepts in its panel (the magic-byte check in
/// `icon_image` still decides).
pub const IMAGE_EXTENSIONS: [&str; 3] = ["png", "jpg", "jpeg"];

fn native_chooser() -> FileChooser {
    // Refuses off macOS: vault_macos::choose_file_async returns false there.
    std::rc::Rc::new(|extensions: &[&str], prompt: &str, done| {
        vault_macos::choose_file_async(extensions, prompt, done)
    })
}

/// Runs `chooser` from an entity update and hands its result to `then` in a later
/// update of `this`. The callback may run inside AppKit's completion handler or
/// synchronously inside a lock's `cancel_chooser` (while gpui holds the app), so it only
/// spawns; the update happens on the next foreground turn. Returns `chooser`'s answer.
pub(crate) fn open_chooser<T: 'static>(
    chooser: &FileChooser,
    cx: &mut Context<T>,
    then: impl FnOnce(&mut T, Option<PathBuf>, &mut Context<T>) + 'static,
) -> bool {
    let this = cx.weak_entity();
    let async_cx = cx.to_async();
    chooser(
        &IMAGE_EXTENSIONS,
        "Choose",
        Box::new(move |path| {
            async_cx
                .spawn(async move |cx| {
                    this.update(cx, |this, cx| then(this, path, cx)).ok();
                })
                .detach();
        }),
    )
}

impl Default for IconImages {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            rejected: HashSet::new(),
            blob_changes: 0,
            clock: Cell::new(0),
            cap: ICON_CACHE_CAP,
            ticket: 0,
            dirty: true,
            drops: Vec::new(),
            decodes: 0,
            chooser: native_chooser(),
            save_chooser: native_save_chooser(),
            cancel_chooser: std::rc::Rc::new(vault_macos::cancel_open_panel),
            choosing: false,
        }
    }
}

impl IconImages {
    /// Marks the cache for a rescan on the next render.
    pub fn invalidate(&mut self) {
        self.dirty = true;
    }

    /// Blobs in the package changed (`SyncEvent::AttachmentsChanged`): rescan on the next
    /// render and give every rejected id one more try. Ready images stay; nothing else on
    /// `AppState` is touched. Bound: the event is coalesced to one per vault-sync poll, so
    /// a permanently bad blob is decoded at most once per event, never in a loop.
    pub fn blobs_changed(&mut self) {
        self.dirty = true;
        self.rejected.clear();
        self.blob_changes = self.blob_changes.wrapping_add(1);
    }

    /// Whether attachment `id` is cached (ready or loading).
    #[cfg(test)]
    pub fn is_cached(&self, id: Uuid) -> bool {
        self.entries.contains_key(&id)
    }

    /// Whether attachment `id` was refused this unlock.
    #[cfg(test)]
    pub fn is_rejected(&self, id: Uuid) -> bool {
        self.rejected.contains(&id)
    }

    fn tick(&self) -> u64 {
        let t = self.clock.get() + 1;
        self.clock.set(t);
        t
    }

    /// Stores a decoded image, evicting the least recently drawn ready images while over
    /// the cap. Returns the evicted images (for the sprite atlas).
    fn insert_ready(&mut self, id: Uuid, image: Arc<RenderImage>) -> Vec<Arc<RenderImage>> {
        let used = Cell::new(self.tick());
        self.rejected.remove(&id);
        self.entries.insert(
            id,
            Cached {
                entry: Entry::Ready(image),
                used,
            },
        );
        let mut evicted = Vec::new();
        while self.entries.len() > self.cap {
            let lru = self
                .entries
                .iter()
                .filter(|(k, c)| **k != id && matches!(c.entry, Entry::Ready(_)))
                .min_by_key(|(_, c)| c.used.get())
                .map(|(k, _)| *k);
            let Some(lru) = lru else { break };
            if let Some(Cached {
                entry: Entry::Ready(image),
                ..
            }) = self.entries.remove(&lru)
            {
                evicted.push(image);
            }
        }
        evicted
    }

    fn reject(&mut self, id: Uuid) {
        self.entries.remove(&id);
        self.rejected.insert(id);
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

impl AppState {
    /// The decoded image of icon attachment `id`, when ready.
    /// Drawing it counts as a use for the LRU order.
    pub fn icon_image(&self, id: Uuid) -> Option<Arc<RenderImage>> {
        let ui = &self.icon_images;
        match ui.entries.get(&id) {
            Some(Cached {
                entry: Entry::Ready(image),
                used,
            }) => {
                used.set(ui.tick());
                Some(image.clone())
            }
            _ => None,
        }
    }

    /// Takes images out of every window's sprite atlas.
    fn evict_icon_images(images: Vec<Arc<RenderImage>>, cx: &mut Context<Self>) {
        for image in images {
            cx.defer(move |cx| cx.drop_image(image, None));
        }
    }

    /// The attachment ids image icons point at now, each with its item: every live or
    /// trashed item's stored icon (Recently Deleted rows and detail draw them too), plus the edit buffer's (an image chosen in this edit), provided the
    /// stored item still carries that reference.
    fn wanted_icon_images(&self) -> HashMap<Uuid, (Uuid, u64)> {
        let mut wanted = HashMap::new();
        let Some(vault) = self.unlocked_vault() else {
            return wanted;
        };
        let mut add = |item: &vault_core::Item, icon: Option<&vault_core::ItemIcon>| {
            if let Some(id) = icon.and_then(icon::image_attachment)
                && let Some(r) = item.attachment(id)
            {
                wanted.insert(id, (item.id, r.size));
            }
        };
        for item in vault.items().chain(vault.deleted_items()) {
            add(item, item.icon.as_ref());
        }
        if let Some(b) = self.edit_buffer()
            && let Some(stored) = vault.get(b.item.id)
        {
            add(stored, b.item.icon.as_ref());
        }
        wanted
    }

    /// Rescans after a vault change (called by the main screen while rendering): drops
    /// queued references, forgets images no item uses, starts decoding new ones.
    pub fn load_icon_images(&mut self, cx: &mut Context<Self>) {
        if self.locked || self.vault.is_none() {
            return;
        }
        if !self.icon_images.drops.is_empty() {
            self.flush_icon_drops(cx);
        }
        if !self.icon_images.dirty {
            return;
        }
        self.icon_images.dirty = false;
        let wanted = self.wanted_icon_images();
        let stale: Vec<Uuid> = self
            .icon_images
            .entries
            .keys()
            .filter(|id| !wanted.contains_key(id))
            .copied()
            .collect();
        for id in stale {
            if let Some(Cached {
                entry: Entry::Ready(image),
                ..
            }) = self.icon_images.entries.remove(&id)
            {
                Self::evict_icon_images(vec![image], cx);
            }
        }
        self.icon_images
            .rejected
            .retain(|id| wanted.contains_key(id));
        for (id, (item, size)) in wanted {
            let ui = &self.icon_images;
            if ui.entries.len() >= ui.cap {
                // Full: never evict for a rescan (no thrash); the rest stay automatic.
                break;
            }
            if !ui.entries.contains_key(&id) && !ui.rejected.contains(&id) {
                self.start_icon_decode(item, id, size, cx);
            }
        }
    }

    fn start_icon_decode(&mut self, item: Uuid, id: Uuid, size: u64, cx: &mut Context<Self>) {
        if self.attachment_state(id) != AttachmentState::Present {
            // Not downloaded or missing: no download from a render; automatic meanwhile.
            return;
        }
        if size > icon_image::STORED_MAX_BYTES {
            // Not an icon this app wrote: refused without reading it.
            self.icon_images.reject(id);
            return;
        }
        let Some(vault) = self.vault.as_ref() else {
            return;
        };
        let reader = match self.attach_store.open(vault, item, id) {
            Ok(reader) => reader,
            Err(_) => {
                self.icon_images.reject(id);
                return;
            }
        };
        let used = Cell::new(self.icon_images.tick());
        self.icon_images.entries.insert(
            id,
            Cached {
                entry: Entry::Loading,
                used,
            },
        );
        self.icon_images.decodes += 1;
        let ticket = self.icon_images.ticket;
        let changes = self.icon_images.blob_changes;
        let task = cx
            .background_executor()
            .spawn(async move { decode_stored(reader, size) });
        cx.spawn(async move |this, cx| {
            let image = task.await;
            this.update(cx, |this, cx| {
                let ui = &mut this.icon_images;
                let loading = matches!(
                    ui.entries.get(&id),
                    Some(Cached {
                        entry: Entry::Loading,
                        ..
                    })
                );
                if ui.ticket != ticket || !loading {
                    if let Some(image) = image {
                        Self::evict_icon_images(vec![image], cx);
                    }
                    return;
                }
                match image {
                    Some(image) => {
                        let evicted = ui.insert_ready(id, image);
                        Self::evict_icon_images(evicted, cx);
                    }
                    // The blobs changed while this one was read: try it once more.
                    None if ui.blob_changes != changes => {
                        ui.entries.remove(&id);
                        ui.dirty = true;
                    }
                    None => ui.reject(id),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// `SyncEvent::AttachmentsChanged`: see [`IconImages::blobs_changed`]. The attachment
    /// rows' state tags are read at render (a `stat`), so the caller's notify refreshes them.
    pub(super) fn icon_blobs_changed(&mut self) {
        self.icon_images.blobs_changed();
    }

    /// Lock / vault switch: forget every decoded image and take them out of the atlas.
    pub(super) fn clear_icon_images(&mut self, cx: &mut Context<Self>) {
        let ui = &mut self.icon_images;
        ui.ticket = ui.ticket.wrapping_add(1);
        ui.dirty = true;
        ui.rejected.clear();
        let images = ui
            .entries
            .drain()
            .filter_map(|(_, c)| match c.entry {
                Entry::Ready(image) => Some(image),
                Entry::Loading => None,
            })
            .collect();
        Self::evict_icon_images(images, cx);
    }

    /// Forgets queued reference removals (the vault they belong to is gone).
    pub(super) fn forget_icon_drops(&mut self) {
        self.icon_images.drops.clear();
    }

    /// Takes attachment references `ids` out of `item` again (now, or as soon as the vault
    /// is back from a task). The blobs go with orphan cleanup.
    pub(super) fn drop_icon_refs(&mut self, item: Uuid, ids: Vec<Uuid>, cx: &mut Context<Self>) {
        if ids.is_empty() {
            return;
        }
        self.icon_images
            .drops
            .extend(ids.into_iter().map(|id| (item, id)));
        self.flush_icon_drops(cx);
    }

    /// Removes the queued references if the vault is here and unlocked. References a merge
    /// or another path already removed are skipped.
    pub(super) fn flush_icon_drops(&mut self, cx: &mut Context<Self>) {
        if self.locked || self.vault.is_none() || self.icon_images.drops.is_empty() {
            return;
        }
        let drops = std::mem::take(&mut self.icon_images.drops);
        let now = text::now_millis();
        let mut removed = false;
        for (item, id) in drops {
            let present = self
                .unlocked_vault()
                .and_then(|v| v.get(item))
                .is_some_and(|i| i.attachment(id).is_some());
            let Some(vault) = self.vault.as_mut() else {
                return;
            };
            if present && self.attach_store.remove(vault, item, id, now).is_ok() {
                removed = true;
            }
        }
        if removed {
            self.vault_changed();
            self.schedule_autosave(cx);
        }
    }

    /// Whether "Drop or choose image…" and drops on the tile work now: editing an item that is in
    /// the vault (a new item has nowhere to attach the blob yet), no task running.
    pub fn can_choose_icon_image(&self) -> bool {
        matches!(self.mode, Mode::Edit(_)) && self.can_attach() && self.busy.is_none()
    }

    /// "Drop or choose image…": a native panel limited to PNG and JPEG
    /// (`vault_macos::choose_file_async`), then [`Self::set_icon_image_file`], the path a
    /// dropped file takes. One panel at a time: a click while it is up does nothing.
    /// Cancel (or no panel, off macOS) changes nothing. The picker stays open.
    ///
    /// The panel does not block: the auto-lock tick and timers keep running while it is
    /// up (M-04), and a lock closes it. A result that arrives after a lock, a vault switch
    /// or another edit session is dropped.
    pub fn pick_icon_image(&mut self, cx: &mut Context<Self>) {
        if !self.can_choose_icon_image() || self.icon_images.choosing {
            return;
        }
        let (lock_gen, epoch, session) = (self.lock_gen, self.epoch, self.edit_session);
        let chooser = self.icon_images.chooser.clone();
        let shown = open_chooser(&chooser, cx, move |this: &mut Self, path, cx| {
            this.icon_images.choosing = false;
            let same =
                this.lock_gen == lock_gen && this.epoch == epoch && this.edit_session == session;
            if same && let Some(path) = path {
                this.set_icon_image_file(path, cx);
            }
            cx.notify();
        });
        // Not shown (a QR panel is up, or off macOS): nothing to wait for.
        self.icon_images.choosing = shown;
    }

    /// Uses the image at `path` as the edited item's icon (open panel or drop on the tile).
    /// Refused with a toast when it is over 512 KB, not a readable PNG or JPEG, or larger
    /// than 8192 px on a side.
    pub fn set_icon_image_file(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if !matches!(self.mode, Mode::Edit(_)) || !self.can_attach() {
            return;
        }
        if self.busy.is_some() {
            self.show_toast("Wait for the current task to finish", cx);
            return;
        }
        let Some(item) = self.edit_buffer().map(|b| b.item.id) else {
            return;
        };
        // The panel's PNG/JPEG filter is UI only (a folder named "x.png" is a package
        // and selectable; Go To accepts any typed path), and drops can be anything: only
        // a regular file is read. An `lstat` here refuses the obvious cases at once; the
        // task then opens the file once, never waiting and never through a final symlink,
        // and checks it again on that handle (findings 18 and 73), so a swap in between
        // cannot hang the task holding the vault.
        if let Err(refusal) = check_regular_file(&path) {
            return self.show_toast(refusal.message(), cx);
        }
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        if let Some(b) = self.edit_buffer_mut() {
            b.icon_loading = true;
        }
        let session = self.edit_session;
        let store = self.attach_store.clone();
        let now = text::now_millis();
        self.run_bg_cx(
            Busy::Attaching,
            cx,
            move || {
                let result = read_and_prepare(&path).and_then(|png| {
                    let image = icon_image::decode_stored(&png).ok().map(render_image);
                    let size = png.len() as u64;
                    store
                        .add(
                            &mut vault,
                            item,
                            icon_image::ATTACHMENT_NAME,
                            &mut Cursor::new(png),
                            size,
                            now,
                        )
                        .map(|id| (id, image))
                        .map_err(|e| format!("Could not add the image: {}", super::error_text(&e)))
                });
                (vault, store, result)
            },
            move |this, (mut vault, store, result), outcome, cx| {
                let editing = this.edit_session == session
                    && matches!(&this.mode, Mode::Edit(b) if b.item.id == item);
                if let Some(b) = this.edit_buffer_mut() {
                    b.icon_loading = false;
                }
                if outcome != Outcome::Fresh || !editing {
                    // Like an add cancelled by a lock: take the reference out again.
                    if let Ok((id, image)) = result {
                        let _ = store.remove(&mut vault, item, id, now);
                        if let Some(image) = image {
                            cx.defer(move |cx| cx.drop_image(image, None));
                        }
                    }
                    this.return_vault(vault, outcome, cx);
                    if outcome == Outcome::Fresh {
                        this.vault_changed();
                    }
                    return;
                }
                this.vault = Some(vault);
                match result {
                    Ok((id, image)) => {
                        if let Some(image) = image {
                            let evicted = this.icon_images.insert_ready(id, image);
                            Self::evict_icon_images(evicted, cx);
                        }
                        if let Some(b) = this.edit_buffer_mut() {
                            b.icon_added.push(id);
                            b.item.icon = Some(icon::image_icon(id));
                            b.error = None;
                            if let Some(cursor) = b.icon_picker.as_mut() {
                                *cursor = PickerCursor::at(PickerCell::Image);
                            }
                        }
                        this.vault_changed();
                    }
                    Err(message) => this.show_toast(message, cx),
                }
                this.resume_autosave(cx);
            },
        );
    }
}

/// Main thread: `path` is, by `lstat`, a regular file (not a directory, package or
/// symlink) of at most 512 KB. Opens nothing.
fn check_regular_file(path: &std::path::Path) -> Result<(), Refusal> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if !m.file_type().is_file() => Err(Refusal::Unreadable),
        Ok(m) if m.len() > icon_image::MAX_INPUT_BYTES => Err(Refusal::TooLarge),
        Ok(_) => Ok(()),
        Err(_) => Err(Refusal::Unreadable),
    }
}

/// The chosen file, opened for reading: a regular file (not a directory, package, FIFO,
/// device or symlink) of at most 512 KB by its handle's `fstat`. Never blocks
/// (`vault_sync::open_user_file`); anything refused, or gone, is `Unreadable`.
fn open_regular_file(path: &std::path::Path) -> Result<std::fs::File, Refusal> {
    match vault_sync::open_user_file(path) {
        Ok((_, len)) if len > icon_image::MAX_INPUT_BYTES => Err(Refusal::TooLarge),
        Ok((file, _)) => Ok(file),
        Err(_) => Err(Refusal::Unreadable),
    }
}

/// Background: the chosen file opened once, read through that handle (capped in case it
/// grew) and turned into the stored PNG.
fn read_and_prepare(path: &std::path::Path) -> Result<Vec<u8>, String> {
    let refuse = |r: Refusal| r.message().to_owned();
    let file = open_regular_file(path).map_err(refuse)?;
    let mut bytes = Vec::new();
    // One byte past the limit is enough to know it is too large.
    file.take(icon_image::MAX_INPUT_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| refuse(Refusal::Unreadable))?;
    icon_image::prepare(&bytes).map_err(refuse)
}

/// Background: a stored icon blob decrypted and decoded, or `None` when it cannot be
/// read or `icon_image::decode_stored` refuses it (too large, over 256 px, not a PNG or
/// JPEG). The decode runs under `image` limits; gpui only receives the pixels.
fn decode_stored(mut reader: Box<dyn std::io::Read + Send>, size: u64) -> Option<Arc<RenderImage>> {
    if size > icon_image::STORED_MAX_BYTES {
        return None;
    }
    let never = AtomicBool::new(false);
    let bytes = super::attachments::read_all(&mut *reader, size, &never).ok()??;
    icon_image::decode_stored(&bytes).ok().map(render_image)
}

/// RGBA pixels as a gpui image (gpui stores BGRA, like its own decoder).
fn render_image(mut rgba: image::RgbaImage) -> Arc<RenderImage> {
    for px in rgba.as_chunks_mut::<4>().0 {
        px.swap(0, 2);
    }
    Arc::new(RenderImage::new(vec![image::Frame::new(rgba)]))
}

/// Ids in `a` but not in `b`, in `a`'s order, without repeats.
pub(super) fn minus(a: impl IntoIterator<Item = Uuid>, keep: Option<Uuid>) -> Vec<Uuid> {
    let mut seen = HashSet::new();
    a.into_iter()
        .filter(|id| Some(*id) != keep && seen.insert(*id))
        .collect()
}

#[cfg(test)]
#[path = "icon_images_tests.rs"]
mod tests;
