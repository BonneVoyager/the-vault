//! The filesystem watcher (03 §1, §3) and conflicted-package name patterns (03 §6).
//!
//! One recursive watch on the package's parent directory covers both the package (`vault.bin`
//! matters; a blob `attachments/<32 hex>.bin` arriving, being replaced or going away only sets
//! a flag that `poll` turns into one [`crate::SyncEvent::AttachmentsChanged`], never a merge;
//! the rest of `attachments/` and `backups/` are ignored) and sibling `*.vault` packages that a cloud provider created as conflicted
//! copies, including a `vault.bin` that arrives inside one after the directory itself. FSEvents
//! watches whole subtrees at the OS level anyway, so this costs one stream start, where a
//! second watch for the package would restart the stream. The debouncer runs without a file-id
//! cache: the recommended macOS cache walks every recursively watched tree up front (possibly
//! all of iCloud Drive), and path classification needs no file ids.
//!
//! Every name and path comparison here is normalisation-insensitive (NFC per component, see
//! [`package::nfc`]): a provider may deliver `A\u{308}` where we wrote `\u{c4}`.
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crossbeam_channel::{Receiver, Sender, TrySendError};
use notify::{EventKind, RecommendedWatcher, RecursiveMode};
use notify_debouncer_full::{DebounceEventResult, Debouncer, NoCache, new_debouncer_opt};

use crate::atomic::parent_dir;
use crate::attachments::parse_blob_name;
use crate::error::SyncError;
use crate::package::{self, VAULT_FILE_NAME, fold_name, strip_prefix_nfc};
use vault_core::Uuid;

/// Debounce window (03 §3).
pub const DEBOUNCE: Duration = Duration::from_millis(500);

/// Capacity of the watcher-to-`poll` signal channel. When it is full the watcher thread drops
/// the signal and sets the rescan flag instead, so nothing is lost: the next `poll` treats
/// the primary as changed and rescans for candidates.
pub(crate) const SIGNAL_CAPACITY: usize = 1024;
/// Most conflict candidates queued for `poll` at once. More are not lost: a dropped event
/// requests a rescan, and a rescan that finds more than this pages through them by path.
pub(crate) const MAX_PENDING_CANDIDATES: usize = 256;

/// At most this many distinct blob ids are remembered between two polls; past it
/// [`BlobChanges::overflow`] stands for "any blob may have changed".
const MAX_BLOB_CHANGES: usize = 1024;

/// Which of our package's blobs changed since `poll` last took the set (review 2026-12-11
/// L-59 follow-up): a package waiting for blobs is looked at again only for the ids it waits
/// on. Filled by the watcher thread, taken by `poll`.
#[derive(Debug, Default)]
pub(crate) struct BlobChanges {
    pub(crate) ids: HashSet<Uuid>,
    /// More than [`MAX_BLOB_CHANGES`] ids changed: treat every id as changed.
    pub(crate) overflow: bool,
}

impl BlobChanges {
    fn note(&mut self, id: Uuid) {
        if self.overflow || self.ids.contains(&id) {
            return;
        }
        if self.ids.len() >= MAX_BLOB_CHANGES {
            self.ids.clear();
            self.overflow = true;
        } else {
            self.ids.insert(id);
        }
    }
}
/// Most conflict candidates one `poll` processes; the rest stay queued for the next one, so
/// the caller's thread is never held for long by a directory full of candidates.
pub(crate) const CANDIDATES_PER_POLL: usize = 8;

/// What the watcher thread tells `SyncedVault::poll`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WatchSignal {
    /// Something happened to `<name>.vault/vault.bin` (or to the package directory itself).
    PrimaryChanged,
    /// A `*.vault` sibling package, or a `vault*.bin` file inside our package, appeared or
    /// changed; it may be a conflicted copy (03 §6).
    CandidateConflict(PathBuf),
    /// The watcher itself reported an error.
    Error(String),
}

/// Which 03 §6 pattern a sibling matched. All three are handled identically (the header's
/// `vault_id` decides); the kind is only logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ConflictKind {
    /// `<name> (<host>'s conflicted copy <date>).vault/`
    Dropbox,
    /// `<name> N.vault/`, N ≥ 2
    ICloud,
    /// Any other `*.vault/`.
    Generic,
}

/// Case-insensitive name equality (Unicode lowercase, like the default APFS volume), also
/// insensitive to the normalisation form (NFC and NFD spellings of a name are equal).
pub(crate) fn same_name(a: &str, b: &str) -> bool {
    a == b || fold_name(a) == fold_name(b)
}

/// Classify an entry name in the package's parent directory against the package's name. `None`
/// for our package itself and for anything that is not a candidate (hidden, non-`.vault`).
pub(crate) fn classify(file: &str, primary: &str) -> Option<ConflictKind> {
    if file.starts_with('.') || same_name(file, primary) {
        return None;
    }
    let lower = fold_name(file);
    let stem = lower.strip_suffix(".vault")?;
    let name = fold_name(primary);
    let name = name.strip_suffix(".vault").unwrap_or(&name).to_owned();
    Some(pattern_kind(stem, &name))
}

/// Whether a file name directly inside our package is a per-file conflicted copy candidate of
/// `vault.bin` (03 §6): `vault*.bin` other than `vault.bin` itself, not hidden. Dropbox,
/// Google Drive and Syncthing sync the package's files individually and conflict on the file.
pub(crate) fn classify_inner(file: &str) -> Option<ConflictKind> {
    if file.starts_with('.') || same_name(file, VAULT_FILE_NAME) {
        return None;
    }
    let lower = fold_name(file);
    let stem = lower.strip_suffix(".bin")?;
    stem.starts_with("vault")
        .then(|| pattern_kind(stem, "vault"))
}

/// Which 03 §6 pattern `stem` (folded by [`fold_name`], extension removed) matches for the
/// folded base name `name`.
fn pattern_kind(stem: &str, name: &str) -> ConflictKind {
    if let Some(rest) = stem.strip_prefix(&format!("{name} ")) {
        // Dropbox: "(<host>'s conflicted copy <date>)"; the apostrophe may be typographic.
        if rest.starts_with('(') && rest.ends_with(')') && rest.contains("conflicted copy") {
            return ConflictKind::Dropbox;
        }
        // iCloud: " 2", " 3", ...
        if !rest.is_empty()
            && rest.bytes().all(|b| b.is_ascii_digit())
            && rest.parse::<u64>().is_ok_and(|n| n >= 2)
        {
            return ConflictKind::ICloud;
        }
    }
    ConflictKind::Generic
}

/// Owns the debouncer; dropping it stops both notify threads. Also holds the candidate
/// queue, which only the caller's thread (`poll`) touches.
pub(crate) struct Watcher {
    _debouncer: Debouncer<RecommendedWatcher, NoCache>,
    pub(crate) signals: Receiver<WatchSignal>,
    /// Set by the watcher thread when a signal could not be queued (channel full) or the OS
    /// asked for a rescan; `poll` then reconciles the primary and rescans for candidates.
    pub(crate) rescan: Arc<AtomicBool>,
    /// Set by the watcher thread when an attachment blob of our package changed (or events
    /// may have been lost); `poll` swaps it, so a burst of blobs coalesces into one event.
    pub(crate) attachments: Arc<AtomicBool>,
    /// The blob ids behind [`Watcher::attachments`].
    pub(crate) blob_changes: Arc<Mutex<BlobChanges>>,
    pub(crate) queue: CandidateQueue,
    /// The directory pass of the scan in progress (security scan 2026-12-05 finding 36: each
    /// page used to list both directories from the start).
    pass: Option<ScanPass>,
    package: PathBuf,
    parent: PathBuf,
    package_name: String,
}

impl Watcher {
    /// Watch the package's parent directory recursively, then queue the existing candidate
    /// siblings (up to [`MAX_PENDING_CANDIDATES`], the rest page in as the queue drains) so
    /// conflicted packages created while we were not running are seen too.
    pub(crate) fn start(package: &Path) -> Result<Self, SyncError> {
        let parent = parent_dir(package).to_owned();
        let package_name = package
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        // FSEvents reports resolved paths (/private/var/... for /var/...), so match events
        // against both spellings of each directory.
        let canonical = |p: &Path| fs::canonicalize(p).unwrap_or_else(|_| p.to_owned());
        let (tx, signals) = crossbeam_channel::bounded(SIGNAL_CAPACITY);
        let rescan = Arc::new(AtomicBool::new(false));
        let attachments = Arc::new(AtomicBool::new(false));
        let blob_changes = Arc::new(Mutex::new(BlobChanges::default()));

        let classifier = Classifier {
            package: [package.to_owned(), canonical(package)],
            parent: [parent.clone(), canonical(&parent)],
            package_name: package_name.clone(),
            tx,
            rescan: rescan.clone(),
            attachments: attachments.clone(),
            blob_changes: blob_changes.clone(),
        };
        let mut debouncer = new_debouncer_opt::<_, RecommendedWatcher, _>(
            DEBOUNCE,
            None,
            move |res: DebounceEventResult| classifier.handle(res),
            NoCache,
            notify::Config::default(),
        )
        .map_err(|e| SyncError::Watch(e.to_string()))?;
        debouncer
            .watch(&parent, RecursiveMode::Recursive)
            .map_err(|e| SyncError::Watch(e.to_string()))?;
        let mut watcher = Self {
            _debouncer: debouncer,
            signals,
            rescan,
            attachments,
            blob_changes,
            queue: CandidateQueue::default(),
            pass: None,
            package: package.to_owned(),
            parent,
            package_name,
        };
        // Scan only once events are flowing, so a package created in between is not missed
        // (seeing it twice is harmless: the queue dedupes and absorption is idempotent).
        watcher.queue.request_scan();
        watcher.scan_if_due();
        tracing::info!(package = %package.display(), "watching vault package");
        Ok(watcher)
    }

    /// Run the next page of a requested or unfinished scan if the queue is empty: candidates
    /// from the pass in progress (or a new one) until the queue is full or the pass ends.
    pub(crate) fn scan_if_due(&mut self) {
        if !self.queue.scan_due() {
            return;
        }
        if !self.queue.scanning() || self.pass.is_none() {
            self.pass = Some(ScanPass::new(&self.parent, &self.package));
        }
        let name = &self.package_name;
        let Some(pass) = self.pass.as_mut() else {
            return;
        };
        let more = self.queue.scan_page(&mut || pass.next(name));
        if !more {
            self.pass = None;
        }
    }
}

/// One directory pass of a scan: the parent directory's entries (candidate siblings of the
/// package), then the package's (per-file candidates), each directory listed once and read
/// on as pages are asked for, entries handed out one at a time (never collected). An entry
/// created during the pass may or may not be seen by it (its own filesystem event queues it);
/// one removed during the pass may still be offered (the candidate path then finds it gone).
struct ScanPass {
    dirs: std::vec::IntoIter<(PathBuf, bool)>,
    /// The directory being read and whether it is the package (per-file candidates).
    current: Option<(PathBuf, bool, fs::ReadDir)>,
}

impl ScanPass {
    fn new(parent: &Path, package: &Path) -> Self {
        Self {
            dirs: vec![(parent.to_owned(), false), (package.to_owned(), true)].into_iter(),
            current: None,
        }
    }

    /// The next candidate of the pass (sibling packages for `package_name`, then per-file
    /// candidates), or `None` when both directories are exhausted.
    fn next(&mut self, package_name: &str) -> Option<PathBuf> {
        loop {
            let Some((dir, inner, entries)) = self.current.as_mut() else {
                let (dir, inner) = self.dirs.next()?;
                note_scan_listing();
                if let Ok(entries) = fs::read_dir(&dir) {
                    self.current = Some((dir, inner, entries));
                }
                continue;
            };
            let Some(entry) = entries.next() else {
                self.current = None;
                continue;
            };
            let Ok(entry) = entry else { continue };
            let name = entry.file_name();
            if let Some(name) = name.to_str() {
                let matches = if *inner {
                    classify_inner(name).is_some()
                } else {
                    classify(name, package_name).is_some()
                };
                if matches {
                    return Some(dir.join(name));
                }
            }
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static SCAN_LISTINGS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(any(test, feature = "test-support"))]
fn note_scan_listing() {
    SCAN_LISTINGS.with(|n| n.set(n.get() + 1));
}

#[cfg(not(any(test, feature = "test-support")))]
fn note_scan_listing() {}

/// Tests only: directory listings started by candidate scans on this thread.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn scan_listings_for_tests() -> usize {
    SCAN_LISTINGS.with(std::cell::Cell::get)
}

/// The bounded, deduplicated set of conflict candidates waiting for `poll`, plus the state
/// of a paged scan. Keys are [`package::path_key`]s (NFC), so an event and a scan spelling the
/// same name in NFC and NFD queue it once; candidates are taken in key order.
///
/// Bounds: at most [`MAX_PENDING_CANDIDATES`] entries. A candidate offered while full is
/// dropped and a rescan is requested. A scan runs only once the queue is empty and fills it
/// from one directory pass, read on page by page (each page stops when the queue is full);
/// the next page runs when the queue is empty again. So every candidate present on disk for
/// the whole pass is eventually queued, with memory bounded by the cap however many entries
/// the directory holds, and each directory is listed once per scan (security scan 2026-12-05
/// finding 36). A rescan requested during a pass runs once that pass ends.
#[derive(Debug, Default)]
pub(crate) struct CandidateQueue {
    pending: BTreeMap<PathBuf, PathBuf>,
    /// A full scan from the start was requested (dropped candidate, rescan signal, start).
    scan_requested: bool,
    /// A scan pass is in progress (more pages to come).
    scanning: bool,
    /// More candidates than fit were seen (dropped, or left for a later scan page) since
    /// the last [`CandidateQueue::take_overflow_report`].
    overflowed: bool,
    /// The overflow warning was emitted for the current episode (reset once idle).
    overflow_reported: bool,
}

impl CandidateQueue {
    /// Queue `path` unless already queued. `false` if it was dropped because the queue is
    /// full (a rescan is then requested).
    pub(crate) fn push(&mut self, path: PathBuf) -> bool {
        let key = package::path_key(&path);
        if self.pending.contains_key(&key) {
            return true;
        }
        if self.pending.len() >= MAX_PENDING_CANDIDATES {
            self.scan_requested = true;
            self.overflowed = true;
            return false;
        }
        self.pending.insert(key, path);
        true
    }

    /// The next candidate to process, in key order.
    pub(crate) fn pop(&mut self) -> Option<PathBuf> {
        let next = self.pending.pop_first().map(|(_, p)| p);
        if self.is_idle() {
            self.overflow_reported = false;
        }
        next
    }

    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn request_scan(&mut self) {
        self.scan_requested = true;
    }

    /// Whether the overflow warning should be emitted now: `true` once per episode (from the
    /// first overflow until the queue is empty with no scan outstanding).
    pub(crate) fn take_overflow_report(&mut self) -> bool {
        std::mem::take(&mut self.overflowed)
            && !std::mem::replace(&mut self.overflow_reported, true)
    }

    fn is_idle(&self) -> bool {
        self.pending.is_empty() && !self.scan_requested && !self.scanning
    }

    /// A scan page may run now: one is requested or unfinished, and the queue is empty.
    pub(crate) fn scan_due(&self) -> bool {
        self.pending.is_empty() && (self.scan_requested || self.scanning)
    }

    /// A pass is in progress (the next page continues it).
    pub(crate) fn scanning(&self) -> bool {
        self.scanning
    }

    /// Run one page of the pass: a new pass when none is in progress (taking the request),
    /// then candidates from `next` until the queue is full or `next` is exhausted. Returns
    /// whether the pass goes on (the queue filled before its end).
    pub(crate) fn scan_page(&mut self, next: &mut dyn FnMut() -> Option<PathBuf>) -> bool {
        if !self.scanning {
            self.scan_requested = false;
            self.scanning = true;
        }
        while self.pending.len() < MAX_PENDING_CANDIDATES {
            let Some(path) = next() else {
                self.scanning = false;
                return false;
            };
            self.pending.entry(package::path_key(&path)).or_insert(path);
        }
        // Full: the rest of the pass waits for the next page.
        self.overflowed = true;
        true
    }
}

/// Where an event path lies relative to the package.
#[derive(Debug, PartialEq, Eq)]
enum Place<'a> {
    /// `vault.bin`, or the package directory itself (replaced or removed wholesale).
    Primary,
    /// A direct child of the parent directory other than our package, or the `vault.bin` or
    /// an `attachments/` entry inside one; carries the child's name.
    Sibling(&'a str),
    /// A per-file conflict candidate directly inside our package ([`classify_inner`]).
    Inner(&'a str),
    /// An attachment blob directly in our package's `attachments/`, named exactly as we name
    /// blobs (`<32 lowercase hex>.bin`; not tmp files, not `orphaned/`); carries its id.
    Blob(Uuid),
    /// Anything else: the rest of `attachments/`, `backups/`, tmp files, other paths under
    /// the parent.
    Ignored,
}

/// Runs on the debouncer thread.
struct Classifier {
    /// The package path as given and canonicalized.
    package: [PathBuf; 2],
    /// Its parent directory, likewise.
    parent: [PathBuf; 2],
    package_name: String,
    tx: Sender<WatchSignal>,
    /// Shared with [`Watcher::rescan`].
    rescan: Arc<AtomicBool>,
    /// Shared with [`Watcher::attachments`].
    attachments: Arc<AtomicBool>,
    /// Shared with [`Watcher::blob_changes`].
    blob_changes: Arc<Mutex<BlobChanges>>,
}

impl Watcher {
    /// The blob ids changed since the last call (and whether the set overflowed).
    pub(crate) fn take_blob_changes(&self) -> BlobChanges {
        std::mem::take(
            &mut *self
                .blob_changes
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Tests only: what the watcher thread records for an event at our blob `id`.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn note_blob_change(&self, id: Uuid) {
        self.blob_changes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .note(id);
        self.attachments.store(true, Ordering::Release);
    }
}

/// `attachments/<blob name>` (as the components after the package): the blob's id.
fn is_blob(dir: Option<Option<&str>>, file: Option<Option<&str>>) -> Option<Uuid> {
    match (dir, file) {
        (Some(Some(d)), Some(Some(f))) if same_name(d, package::ATTACHMENTS_DIR) => {
            parse_blob_name(f)
        }
        _ => None,
    }
}

impl Classifier {
    /// Queue `signal` without blocking; if the channel is full, drop it and ask `poll` for a
    /// rescan (which also reconciles the primary), so the drop loses nothing.
    fn send(&self, signal: WatchSignal) {
        match self.tx.try_send(signal) {
            Ok(()) | Err(TrySendError::Disconnected(_)) => {}
            Err(TrySendError::Full(_)) => {
                if !self.rescan.swap(true, Ordering::AcqRel) {
                    tracing::warn!("watcher signal queue full; rescanning on the next poll");
                }
            }
        }
    }

    fn place<'a>(&self, path: &'a Path) -> Place<'a> {
        for pkg in &self.package {
            if let Some(rel) = strip_prefix_nfc(path, pkg) {
                let mut parts = rel.components().map(|c| c.as_os_str().to_str());
                return match (parts.next(), parts.next(), parts.next()) {
                    (None, _, _) => Place::Primary,
                    (Some(Some(f)), None, _) if same_name(f, VAULT_FILE_NAME) => Place::Primary,
                    (Some(Some(f)), None, _) if classify_inner(f).is_some() => Place::Inner(f),
                    (d, f @ Some(_), None) => is_blob(d, f).map_or(Place::Ignored, Place::Blob),
                    _ => Place::Ignored,
                };
            }
        }
        let Some(rel) = self.parent.iter().find_map(|d| strip_prefix_nfc(path, d)) else {
            return Place::Ignored;
        };
        let mut parts = rel.components().map(|c| c.as_os_str().to_str());
        let (Some(Some(name)), inner, blob, None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Place::Ignored;
        };
        // `X.vault/attachments/<file>` counts too: a deferred absorption waits for blobs.
        let inner_is_vault_file = match (inner, blob) {
            (None, _) => false,
            (Some(Some(f)), None) if same_name(f, VAULT_FILE_NAME) => true,
            (Some(Some(d)), Some(Some(_))) if same_name(d, package::ATTACHMENTS_DIR) => false,
            _ => return Place::Ignored,
        };
        if same_name(name, &self.package_name) {
            if blob.is_some() {
                return is_blob(inner, blob).map_or(Place::Ignored, Place::Blob);
            }
            // Case-insensitive volume: another spelling of our own package.
            return if inner.is_none() || inner_is_vault_file {
                Place::Primary
            } else {
                Place::Ignored
            };
        }
        Place::Sibling(name)
    }

    fn handle(&self, res: DebounceEventResult) {
        let events = match res {
            Ok(events) => events,
            Err(errors) => {
                for e in errors {
                    self.send(WatchSignal::Error(format!("watcher: {e}")));
                }
                return;
            }
        };
        let mut primary = false;
        let mut seen = HashSet::new();
        for event in &events {
            if matches!(event.kind, EventKind::Access(_)) {
                continue;
            }
            if event.need_rescan() {
                // The scan itself runs in `poll`, bounded by the candidate queue.
                self.rescan.store(true, Ordering::Release);
                // Lost events may include blobs.
                self.attachments.store(true, Ordering::Release);
                primary = true;
            }
            for path in &event.paths {
                match self.place(path) {
                    Place::Primary => primary = true,
                    Place::Sibling(name) => {
                        if classify(name, &self.package_name).is_some() && seen.insert(name) {
                            self.send(WatchSignal::CandidateConflict(self.parent[0].join(name)));
                        }
                    }
                    Place::Inner(name) => {
                        if classify_inner(name).is_some() && seen.insert(name) {
                            self.send(WatchSignal::CandidateConflict(self.package[0].join(name)));
                        }
                    }
                    // Any kind (create, rename into or out of place, data or metadata change
                    // when a provider materialises a placeholder, removal): FSEvents coalesces
                    // flags, so the kind is not a reliable filter. One flag per batch.
                    Place::Blob(id) => {
                        self.blob_changes
                            .lock()
                            .unwrap_or_else(PoisonError::into_inner)
                            .note(id);
                        self.attachments.store(true, Ordering::Release);
                    }
                    Place::Ignored => {}
                }
            }
        }
        if primary {
            self.send(WatchSignal::PrimaryChanged);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflict_patterns() {
        let p = "Test.vault";
        assert_eq!(
            classify("Test (Chris's conflicted copy 2026-10-29).vault", p),
            Some(ConflictKind::Dropbox)
        );
        assert_eq!(
            classify("test (MacBook’s Conflicted Copy 2026-10-29 (1)).VAULT", p),
            Some(ConflictKind::Dropbox)
        );
        assert_eq!(classify("Test 2.vault", p), Some(ConflictKind::ICloud));
        assert_eq!(classify("test 17.vault", p), Some(ConflictKind::ICloud));
        assert_eq!(classify("Test 1.vault", p), Some(ConflictKind::Generic));
        assert_eq!(classify("Test 0.vault", p), Some(ConflictKind::Generic));
        assert_eq!(classify("other.vault", p), Some(ConflictKind::Generic));
        assert_eq!(classify("Test copy.vault", p), Some(ConflictKind::Generic));
        for not in [
            "Test.vault",
            "test.VAULT",
            ".Test.vault.tmp-0011aabb",
            ".Test 2.vault.icloud",
            "Test.vault.backups",
            "vault.bin",
            "notes.txt",
            "vault",
        ] {
            assert_eq!(classify(not, p), None, "{not}");
        }
    }

    fn classifier() -> (Classifier, Receiver<WatchSignal>) {
        let (tx, rx) = crossbeam_channel::unbounded();
        let c = Classifier {
            package: [
                PathBuf::from("/d/Test.vault"),
                PathBuf::from("/private/d/Test.vault"),
            ],
            parent: [PathBuf::from("/d"), PathBuf::from("/private/d")],
            package_name: "Test.vault".to_owned(),
            tx,
            rescan: Arc::default(),
            attachments: Arc::default(),
            blob_changes: Arc::default(),
        };
        (c, rx)
    }

    #[test]
    fn event_places() {
        let (c, _rx) = classifier();
        for primary in [
            "/d/Test.vault/vault.bin",
            "/private/d/Test.vault/vault.bin",
            "/d/Test.vault/VAULT.BIN",
            "/d/Test.vault",
            "/d/test.VAULT",
        ] {
            assert_eq!(c.place(Path::new(primary)), Place::Primary, "{primary}");
        }
        for blob in [
            "/d/Test.vault/attachments/00000000000000000000000000000001.bin",
            "/private/d/Test.vault/attachments/0123456789abcdef0123456789abcdef.bin",
            "/d/Test.vault/Attachments/00000000000000000000000000000001.bin",
            // Another spelling of our own package on a case-insensitive volume.
            "/d/test.vault/attachments/00000000000000000000000000000001.bin",
        ] {
            assert!(matches!(c.place(Path::new(blob)), Place::Blob(_)), "{blob}");
        }
        for ignored in [
            "/d/Test.vault/attachments",
            "/d/Test.vault/attachments/orphaned",
            "/d/Test.vault/attachments/orphaned/00000000000000000000000000000001.bin",
            "/d/Test.vault/attachments/orphaned/00000000000000000000000000000001.bin.2",
            "/d/Test.vault/attachments/.00000000000000000000000000000001.bin.tmp-0011aabb",
            "/d/Test.vault/attachments/00000000000000000000000000000001.bin.tmp",
            "/d/Test.vault/attachments/0123456789ABCDEF0123456789ABCDEF.bin",
            "/d/Test.vault/attachments/00000000-0000-0000-0000-000000000001.bin",
            "/d/Test.vault/attachments/0000000000000000000000000000001.bin",
            "/d/Test.vault/attachments/0000000000000000000000000000000g.bin",
            "/d/Test.vault/attachments/icon.png",
            "/d/Test.vault/00000000000000000000000000000001.bin",
            "/d/Test.vault/backups/00000000000000000000000000000001.bin",
            "/d/Test.vault/backups/attachments/00000000000000000000000000000001.bin",
            "/d/test.vault/attachments/orphaned/00000000000000000000000000000001.bin",
            "/d/Other.vault/attachments/orphaned/00000000000000000000000000000001.bin",
            "/d/sub/Test.vault/attachments/00000000000000000000000000000001.bin",
            "/elsewhere/Test.vault/attachments/00000000000000000000000000000001.bin",
            "/d/Test.vault/backups/Test-2026-10-28T14-03-11Z.vault.bin",
            "/d/Test.vault/backups/conflict-2026-10-28T14-03-11Z-Test 2.vault/vault.bin",
            "/d/Test.vault/.vault.bin.tmp-0011aabb",
            "/d/Test.vault/.DS_Store",
            "/d/Test.vault/attachments/00000000000000000000000000000001 (Mac's conflicted copy).bin",
            "/d/Test.vault/attachments/00000000000000000000000000000001 2.bin",
            "/d/Test.vault/notes.bin",
            "/d/Test.vault/backups/vault 2.bin",
            "/d/Test 2.vault/attachments",
            "/d/Test 2.vault/attachments/x/y.bin",
            "/d/Test 2.vault/backups",
            "/d/Test 2.vault/backups/x.vault.bin",
            "/d/sub/Test 2.vault",
            "/d",
            "/elsewhere/Test 2.vault",
        ] {
            assert_eq!(c.place(Path::new(ignored)), Place::Ignored, "{ignored}");
        }
        for sibling in [
            "/private/d/Test 2.vault",
            "/d/Test 2.vault/vault.bin",
            "/d/Test 2.vault/Vault.bin",
            "/d/Test 2.vault/attachments/00000000000000000000000000000001.bin",
        ] {
            assert_eq!(
                c.place(Path::new(sibling)),
                Place::Sibling("Test 2.vault"),
                "{sibling}"
            );
        }
        for (inner, name) in [
            (
                "/d/Test.vault/vault (Mac's conflicted copy 2026-10-30).bin",
                "vault (Mac's conflicted copy 2026-10-30).bin",
            ),
            ("/private/d/Test.vault/vault 2.bin", "vault 2.bin"),
            ("/d/Test.vault/Vault 3.BIN", "Vault 3.BIN"),
        ] {
            assert_eq!(c.place(Path::new(inner)), Place::Inner(name), "{inner}");
        }
    }

    #[test]
    fn inner_conflict_patterns() {
        assert_eq!(
            classify_inner("vault (Chris's conflicted copy 2026-10-30).bin"),
            Some(ConflictKind::Dropbox)
        );
        assert_eq!(classify_inner("vault 2.bin"), Some(ConflictKind::ICloud));
        assert_eq!(classify_inner("VAULT 12.BIN"), Some(ConflictKind::ICloud));
        assert_eq!(
            classify_inner("vault-copy.bin"),
            Some(ConflictKind::Generic)
        );
        for not in [
            "vault.bin",
            "Vault.BIN",
            ".vault.bin.tmp-0011aabb",
            ".vault 2.bin",
            "vault 2.bin.tmp",
            "notes.bin",
            "attachments",
        ] {
            assert_eq!(classify_inner(not), None, "{not}");
        }
    }

    #[test]
    fn non_ascii_and_spaced_names() {
        let p = "Ärzte Tresor.vault";
        assert_eq!(classify("ärzte tresor.VAULT", p), None);
        assert_eq!(
            classify("ÄRZTE TRESOR 2.vault", p),
            Some(ConflictKind::ICloud)
        );
        assert_eq!(
            classify("Ärzte Tresor (Mac’s conflicted copy 2026-10-30).vault", p),
            Some(ConflictKind::Dropbox)
        );
        assert!(same_name("Ärzte Tresor.vault", "ärzte tresor.vault"));
        assert!(!same_name("Ärzte.vault", "Arzte.vault"));
    }

    /// `Ärzte` with Ä precomposed (NFC) and decomposed (NFD), under a parent `Café` likewise.
    const NFC_NAME: &str = "\u{c4}rzte.vault";
    const NFD_NAME: &str = "A\u{308}rzte.vault";
    const NFC_DIR: &str = "/d/Caf\u{e9}";
    const NFD_DIR: &str = "/d/Cafe\u{301}";

    /// A package created with NFC names (directory and package).
    fn nfc_classifier() -> (Classifier, Receiver<WatchSignal>) {
        let (tx, rx) = crossbeam_channel::unbounded();
        let pkg = PathBuf::from(NFC_DIR).join(NFC_NAME);
        let c = Classifier {
            package: [pkg.clone(), pkg],
            parent: [PathBuf::from(NFC_DIR), PathBuf::from(NFC_DIR)],
            package_name: NFC_NAME.to_owned(),
            tx,
            rescan: Arc::default(),
            attachments: Arc::default(),
            blob_changes: Arc::default(),
        };
        (c, rx)
    }

    #[test]
    fn nfd_event_paths_classify_like_nfc() {
        let (c, _rx) = nfc_classifier();
        for dir in [NFC_DIR, NFD_DIR] {
            for primary in [
                format!("{dir}/{NFD_NAME}/vault.bin"),
                format!("{dir}/{NFD_NAME}"),
                format!("{dir}/{NFC_NAME}/vault.bin"),
                format!("{dir}/a\u{308}RZTE.vault/vault.bin"),
            ] {
                assert_eq!(c.place(Path::new(&primary)), Place::Primary, "{primary}");
            }
            let inner = format!("{dir}/{NFD_NAME}/vault 2.bin");
            assert_eq!(c.place(Path::new(&inner)), Place::Inner("vault 2.bin"));
            let blob = format!("{dir}/{NFD_NAME}/attachments/00000000000000000000000000000001.bin");
            assert!(
                matches!(c.place(Path::new(&blob)), Place::Blob(_)),
                "{blob}"
            );
            for ignored in [
                format!(
                    "{dir}/{NFD_NAME}/attachments/orphaned/00000000000000000000000000000001.bin"
                ),
                format!("{dir}/{NFD_NAME}/backups/x.vault.bin"),
            ] {
                assert_eq!(c.place(Path::new(&ignored)), Place::Ignored, "{ignored}");
            }
            let sibling = "A\u{308}rzte 2.vault";
            for path in [
                format!("{dir}/{sibling}"),
                format!("{dir}/{sibling}/vault.bin"),
            ] {
                assert_eq!(c.place(Path::new(&path)), Place::Sibling(sibling), "{path}");
            }
        }
        // Differs by more than normalisation: another directory, another package.
        assert_eq!(
            c.place(Path::new("/d/Cafe/\u{c4}rzte.vault/vault.bin")),
            Place::Ignored
        );
        assert_eq!(
            c.place(Path::new("/d/Caf\u{e9}/Arzte.vault/vault.bin")),
            Place::Sibling("Arzte.vault")
        );
    }

    #[test]
    fn nfd_siblings_match_the_nfc_package_name() {
        assert_eq!(classify(NFD_NAME, NFC_NAME), None);
        assert_eq!(classify(NFC_NAME, NFD_NAME), None);
        assert_eq!(
            classify("A\u{308}rzte 2.vault", NFC_NAME),
            Some(ConflictKind::ICloud)
        );
        assert_eq!(
            classify("\u{c4}rzte 3.vault", NFD_NAME),
            Some(ConflictKind::ICloud)
        );
        assert_eq!(
            classify(
                "A\u{308}rzte (Mac's conflicted copy 2026-10-30).vault",
                NFC_NAME
            ),
            Some(ConflictKind::Dropbox)
        );
        // Not the same name: only the generic "any *.vault" rule applies (the header decides).
        assert_eq!(
            classify("Arzte 2.vault", NFC_NAME),
            Some(ConflictKind::Generic)
        );
        assert_eq!(
            classify("A\u{300}rzte 2.vault", NFC_NAME),
            Some(ConflictKind::Generic)
        );
        assert_eq!(classify("A\u{308}rzte.txt", NFC_NAME), None);
        // `vault.bin` spelled with a decomposed letter cannot occur (ASCII), but `vault 2.bin`
        // with a provider-added suffix still matches whatever form the rest is in.
        assert_eq!(classify_inner("vault 2.bin"), Some(ConflictKind::ICloud));
        assert!(same_name(NFC_NAME, NFD_NAME));
        assert!(same_name("\u{e4}RZTE.vault", NFD_NAME));
        assert!(!same_name("Arzte.vault", NFD_NAME));
    }

    #[test]
    fn handler_sends_signals_for_nfd_events() {
        use notify::event::{CreateKind, ModifyKind};
        use notify_debouncer_full::DebouncedEvent;
        use std::time::Instant;

        let (c, rx) = nfc_classifier();
        let ev = |kind: EventKind, p: String| {
            DebouncedEvent::new(notify::Event::new(kind).add_path(p.into()), Instant::now())
        };
        let modify = EventKind::Modify(ModifyKind::Any);
        let create = EventKind::Create(CreateKind::Folder);
        c.handle(Ok(vec![
            ev(modify, format!("{NFD_DIR}/{NFD_NAME}/vault.bin")),
            ev(create, format!("{NFD_DIR}/A\u{308}rzte 2.vault")),
            ev(create, format!("{NFD_DIR}/Arzte.txt")),
        ]));
        let got: Vec<WatchSignal> = rx.try_iter().collect();
        assert_eq!(
            got,
            [
                WatchSignal::CandidateConflict(PathBuf::from(NFC_DIR).join("A\u{308}rzte 2.vault")),
                WatchSignal::PrimaryChanged,
            ]
        );
    }

    /// Blob events of our package set the attachments flag once per batch and send no
    /// signal (no merge, no candidate); other packages' blobs and non-blob names do nothing.
    #[test]
    fn blob_events_set_the_flag_only() {
        use notify::event::{CreateKind, ModifyKind, RemoveKind, RenameMode};
        use notify_debouncer_full::DebouncedEvent;
        use std::time::Instant;

        let (c, rx) = classifier();
        let ev = |kind: EventKind, p: &str| {
            DebouncedEvent::new(notify::Event::new(kind).add_path(p.into()), Instant::now())
        };
        let create = EventKind::Create(CreateKind::File);
        let blob = "/d/Test.vault/attachments/00000000000000000000000000000001.bin";
        c.handle(Ok(vec![
            ev(
                create,
                "/d/Test.vault/attachments/.00000000000000000000000000000001.bin.tmp-01",
            ),
            ev(
                create,
                "/d/Test.vault/attachments/orphaned/00000000000000000000000000000001.bin",
            ),
            ev(
                create,
                "/d/Other.vault/attachments/00000000000000000000000000000001.bin",
            ),
            ev(create, "/d/Test.vault/attachments/notes.bin"),
            ev(EventKind::Access(notify::event::AccessKind::Any), blob),
        ]));
        assert!(!c.attachments.load(Ordering::Acquire));
        // `Other.vault` is a candidate sibling: its blob re-checks it (existing rule).
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            [WatchSignal::CandidateConflict(PathBuf::from(
                "/d/Other.vault"
            ))]
        );
        for kind in [
            create,
            EventKind::Modify(ModifyKind::Name(RenameMode::To)),
            EventKind::Modify(ModifyKind::Metadata(notify::event::MetadataKind::Any)),
            EventKind::Modify(ModifyKind::Data(notify::event::DataChange::Any)),
            EventKind::Remove(RemoveKind::File),
        ] {
            c.attachments.store(false, Ordering::Release);
            let burst = (1..=50)
                .map(|i| ev(kind, &format!("/d/Test.vault/attachments/{i:032x}.bin")))
                .collect();
            c.handle(Ok(burst));
            assert!(c.attachments.load(Ordering::Acquire), "{kind:?}");
            assert_eq!(rx.try_iter().count(), 0, "{kind:?} sent a signal");
        }
    }

    #[test]
    fn need_rescan_also_flags_attachments() {
        use notify::event::Flag;
        use notify_debouncer_full::DebouncedEvent;
        use std::time::Instant;

        let (c, _rx) = classifier();
        let event = notify::Event::new(EventKind::Other).set_flag(Flag::Rescan);
        c.handle(Ok(vec![DebouncedEvent::new(event, Instant::now())]));
        assert!(c.attachments.load(Ordering::Acquire));
    }

    fn cand(i: usize) -> PathBuf {
        PathBuf::from(format!("/d/Test {i:04}.vault"))
    }

    #[test]
    fn queue_dedupes_and_caps() {
        let mut q = CandidateQueue::default();
        assert!(q.push(cand(1)));
        assert!(q.push(cand(1)));
        // The same name in NFD is the same candidate.
        assert!(q.push(PathBuf::from("/d/\u{c4}rzte 2.vault")));
        assert!(q.push(PathBuf::from("/d/A\u{308}rzte 2.vault")));
        assert_eq!(q.len(), 2);
        for i in 2..MAX_PENDING_CANDIDATES {
            assert!(q.push(cand(i)));
        }
        assert_eq!(q.len(), MAX_PENDING_CANDIDATES);
        assert!(!q.take_overflow_report());
        assert!(!q.push(cand(9999)), "pushed past the cap");
        assert_eq!(q.len(), MAX_PENDING_CANDIDATES);
        assert!(q.take_overflow_report());
        assert!(!q.take_overflow_report(), "reported twice in one episode");
        // Not due until the queue is empty.
        assert!(!q.scan_due());
        while q.pop().is_some() {}
        assert!(q.scan_due(), "the drop must request a rescan");
    }

    /// 300 candidates on disk: pages of at most the cap, every one queued exactly once, and
    /// the scan finishes.
    #[test]
    fn paged_scan_covers_every_candidate_once() {
        let all: Vec<PathBuf> = (0..300).rev().map(cand).collect();
        let mut q = CandidateQueue::default();
        q.request_scan();
        let mut seen = Vec::new();
        let mut pages = 0;
        // One pass over the source, read on page by page.
        let mut source = all.iter().cloned();
        while q.scan_due() {
            pages += 1;
            assert!(pages < 10, "scan does not terminate");
            q.scan_page(&mut || source.next());
            assert!(q.len() <= MAX_PENDING_CANDIDATES);
            while let Some(p) = q.pop() {
                seen.push(p);
            }
        }
        assert_eq!(pages, 2);
        let mut want = all.clone();
        want.sort();
        seen.sort();
        assert_eq!(seen, want);
        assert!(q.take_overflow_report());
    }

    #[test]
    fn full_channel_drops_and_requests_rescan() {
        let (tx, rx) = crossbeam_channel::bounded(2);
        let rescan = Arc::new(AtomicBool::new(false));
        let c = Classifier {
            package: [
                PathBuf::from("/d/Test.vault"),
                PathBuf::from("/d/Test.vault"),
            ],
            parent: [PathBuf::from("/d"), PathBuf::from("/d")],
            package_name: "Test.vault".to_owned(),
            tx,
            rescan: rescan.clone(),
            attachments: Arc::default(),
            blob_changes: Arc::default(),
        };
        c.send(WatchSignal::PrimaryChanged);
        c.send(WatchSignal::PrimaryChanged);
        assert!(!rescan.load(Ordering::Acquire));
        c.send(WatchSignal::CandidateConflict(cand(1)));
        assert!(
            rescan.load(Ordering::Acquire),
            "drop did not request a rescan"
        );
        assert_eq!(rx.try_iter().count(), 2);
    }

    /// An OS "rescan" event no longer scans on the watcher thread; it sets the flag.
    #[test]
    fn need_rescan_event_sets_the_flag() {
        use notify::event::Flag;
        use notify_debouncer_full::DebouncedEvent;
        use std::time::Instant;

        let (c, rx) = classifier();
        let event = notify::Event::new(EventKind::Other).set_flag(Flag::Rescan);
        c.handle(Ok(vec![DebouncedEvent::new(event, Instant::now())]));
        assert!(c.rescan.load(Ordering::Acquire));
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            [WatchSignal::PrimaryChanged]
        );
    }
}
