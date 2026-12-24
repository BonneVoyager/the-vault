//! Plaintext temp files and their sweep (security review 2026-11-28 I-20).
//!
//! The app writes plaintext in two places, both beside the target the user picked in a
//! save panel: the CSV export (`state::transfer`, `<dir>/.vault-export-XXXXXXXX.tmp`)
//! and "Save decrypted copy…" (`state::attachments`, `<dir>/.vault-save-XXXXXXXX.tmp`),
//! `XXXXXXXX` being eight lowercase hex digits. Each temp is created exclusively, fsynced
//! and renamed over the target; [`TempFile`] removes it on every other way out, a panic
//! included. A crash or kill between create and rename still leaves it.
//!
//! The app cannot scan the disk, so `settings.json` remembers the folders of the last
//! [`MAX_DIRS`] plaintext writes (the folder only, never a file name), recorded before the
//! temp is created, and [`sweep`] runs at launch and after each unlock: in each such
//! folder it deletes regular files of the current user whose name matches exactly the
//! pattern above and that are at least [`STALE_AFTER`] old. It never follows a link,
//! never recurses and never touches any other name. (`settings.json` itself is written
//! through `write_private` too, so its own temps carry the export prefix.) The same sweep
//! also removes the CLI's `attach get` leftovers, `.vault-attach-<16 lowercase hex>.tmp`
//! (05 §2.5), in the same folders under the same conditions.

use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime};

/// The CSV export's temp prefix.
pub const EXPORT_PREFIX: &str = ".vault-export-";
/// "Save decrypted copy…"'s temp prefix.
pub const SAVE_PREFIX: &str = ".vault-save-";
const SUFFIX: &str = ".tmp";
/// Folders remembered for the sweep.
pub const MAX_DIRS: usize = 16;
/// A temp younger than this may belong to a write in progress (another window, a
/// second app instance): left alone.
pub const STALE_AFTER: Duration = Duration::from_secs(10 * 60);

/// A fresh random temp path in `dir` with `prefix`.
pub fn temp_path(dir: &Path, prefix: &str) -> PathBuf {
    use rand::RngCore as _;
    dir.join(format!(
        "{prefix}{:08x}{SUFFIX}",
        rand::rngs::OsRng.next_u32()
    ))
}

/// The CLI's `attach get` temp prefix (vault-cli writes the attachment beside its target;
/// 05 §2.5): swept here too, in the same folders and under the same conditions.
pub const CLI_ATTACH_PREFIX: &str = ".vault-attach-";

/// True only for a name [`temp_path`] makes (a prefix, eight lowercase hex digits, `.tmp`)
/// or a CLI `attach get` leftover ([`CLI_ATTACH_PREFIX`], sixteen lowercase hex digits,
/// `.tmp`).
pub fn is_own_temp(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    [
        (EXPORT_PREFIX, 8),
        (SAVE_PREFIX, 8),
        (CLI_ATTACH_PREFIX, 16),
    ]
    .iter()
    .any(|&(prefix, digits)| {
        name.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(SUFFIX))
            .is_some_and(|hex| {
                hex.len() == digits && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            })
    })
}

/// The folder to remember for a plaintext write to `target`: absolute and UTF-8 (the
/// list is JSON), else `None`.
pub fn dir_of(target: &Path) -> Option<PathBuf> {
    let dir = target.parent()?;
    (dir.is_absolute() && dir.to_str().is_some()).then(|| dir.to_owned())
}

/// Moves `dir` to the front of `list`, de-duplicated, at most [`MAX_DIRS`]. Returns
/// whether the list changed.
pub fn remember(list: &mut Vec<PathBuf>, dir: PathBuf) -> bool {
    if list.first() == Some(&dir) {
        return false;
    }
    list.retain(|d| *d != dir);
    list.insert(0, dir);
    list.truncate(MAX_DIRS);
    true
}

/// The current user's uid, read from the home folder's owner (vault-app has no `unsafe`
/// for `getuid`). A home folder owned by someone else makes the sweep delete nothing.
pub fn current_uid() -> Option<u32> {
    fs::metadata(dirs::home_dir()?).ok().map(|m| m.uid())
}

/// Sweeps every folder in `dirs`. Returns how many files it deleted.
pub fn sweep(dirs: &[PathBuf], now: SystemTime) -> usize {
    let Some(uid) = current_uid() else {
        return 0;
    };
    dirs.iter().map(|d| sweep_dir(d, now, uid)).sum()
}

/// Deletes, directly in `dir` (itself a real folder, not a link), each regular file
/// owned by `uid` whose name [`is_own_temp`] accepts and whose mtime is at least
/// [`STALE_AFTER`] before `now`. Entries are judged by `lstat`: a link is never followed
/// or deleted, a folder never entered.
pub fn sweep_dir(dir: &Path, now: SystemTime, uid: u32) -> usize {
    if !fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in entries.flatten() {
        if !is_own_temp(&entry.file_name()) {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        // A future mtime is not old.
        let stale = meta
            .modified()
            .ok()
            .and_then(|t| now.duration_since(t).ok())
            .is_some_and(|age| age >= STALE_AFTER);
        if meta.file_type().is_file()
            && meta.uid() == uid
            && stale
            && fs::remove_file(&path).is_ok()
        {
            removed += 1;
        }
    }
    removed
}

/// A temp file this process created: removed on drop unless [`Self::published`] said the
/// rename took it. Create it only after the exclusive create succeeded, so a name that
/// was already taken is never removed.
pub struct TempFile {
    path: PathBuf,
    published: bool,
}

impl TempFile {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            published: false,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The temp was renamed over its target: nothing to remove.
    pub fn published(mut self) {
        self.published = true;
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if !self.published {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// A save panel's pick, bound to the identity of its folder (security scan 2026-12-05
/// findings 53 and 63, owner decision: re-check the folder just before writing, not
/// dirfd-anchored). Captured when the panel answers; [`create_temp`] and [`publish`](PlainTemp::publish)
/// check that the folder path still names the same real directory, by `(dev, ino)`
/// from a no-follow `lstat`, and refuse with [`is_folder_changed`] otherwise. Accepted
/// residual: the instant between the last check and the rename.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChosenTarget {
    path: PathBuf,
    dir: PathBuf,
    id: (u64, u64),
}

impl ChosenTarget {
    /// Records the folder of `picked`. A folder that is itself a symlink (a symlinked
    /// `~/Downloads`, say) is resolved once, now, and the target moves into the folder it
    /// names; after that only that real folder is accepted.
    pub fn capture(picked: &Path) -> io::Result<Self> {
        let name = picked.file_name().ok_or_else(folder_changed)?;
        let parent = picked
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let dir = match fs::symlink_metadata(parent) {
            Ok(m) if m.file_type().is_symlink() => {
                fs::canonicalize(parent).map_err(|_| folder_changed())?
            }
            _ => parent.to_owned(),
        };
        let id = dir_identity(&dir).ok_or_else(folder_changed)?;
        Ok(Self {
            path: dir.join(name),
            dir,
            id,
        })
    }

    /// The file to write (in the recorded folder).
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// `Ok` while the folder path still names the recorded real directory.
    pub fn verify(&self) -> io::Result<()> {
        if dir_identity(&self.dir) == Some(self.id) {
            Ok(())
        } else {
            Err(folder_changed())
        }
    }
}

/// `(dev, ino)` of `dir` by `lstat`, if it is a real directory (not a symlink).
fn dir_identity(dir: &Path) -> Option<(u64, u64)> {
    let m = fs::symlink_metadata(dir).ok()?;
    m.file_type().is_dir().then(|| (m.dev(), m.ino()))
}

/// Marker inside the `io::Error` of a refused [`ChosenTarget::verify`].
#[derive(Debug)]
struct FolderChanged;

impl std::fmt::Display for FolderChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the chosen folder changed")
    }
}

impl std::error::Error for FolderChanged {}

fn folder_changed() -> io::Error {
    io::Error::other(FolderChanged)
}

/// Whether `e` is [`ChosenTarget::verify`]'s refusal.
pub fn is_folder_changed(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|inner| inner.is::<FolderChanged>())
}

/// A plaintext temp in a chosen folder, from [`create_temp`]. Unless [`Self::publish`]
/// renamed it into place it is emptied through its handle when dropped, then removed by
/// path: if the folder was moved meanwhile the path no longer reaches it, but no plaintext
/// is left in it (an empty file may be).
pub struct PlainTemp {
    file: fs::File,
    tmp: Option<TempFile>,
}

impl PlainTemp {
    pub fn file(&mut self) -> &mut fs::File {
        &mut self.file
    }

    /// Marks the written temp quarantined, as a download is (security review 2026-12-11
    /// L-61: an attachment may have arrived by sync from another Mac). By path, the only
    /// public API; called after the last byte and before [`Self::publish`], never after the
    /// rename. The mark is on the inode, so it survives the rename into place.
    pub fn mark_quarantined(&self) -> io::Result<()> {
        let Some(tmp) = self.tmp.as_ref() else {
            return Err(io::Error::other(
                "quarantine: the temp was already published",
            ));
        };
        // Tests never reach the real API: each call adds a row to the developer's
        // LaunchServices quarantine database. Recorded, then Ok or the injected failure.
        #[cfg(test)]
        {
            test_hooks::MARKED.with(|m| m.borrow_mut().push(tmp.path().to_owned()));
            test_hooks::ON_MARK.with(|h| {
                if let Some(hook) = h.borrow_mut().as_mut() {
                    hook(tmp.path());
                }
            });
            match test_hooks::FAIL_MARK.with(std::cell::Cell::get) {
                Some(kind) => Err(kind.into()),
                None => Ok(()),
            }
        }
        #[cfg(not(test))]
        vault_macos::mark_quarantined(tmp.path())
    }

    /// Renames the written temp over `target`'s file if the folder is still the one
    /// chosen; otherwise (or if the rename fails) the temp is emptied and removed. With
    /// `cancel` set (a lock meanwhile) nothing is published: `Ok(false)`, temp removed.
    pub fn publish(mut self, target: &ChosenTarget, cancel: &AtomicBool) -> io::Result<bool> {
        #[cfg(test)]
        if let Some(hook) = test_hooks::BEFORE_PUBLISH.with(|h| h.borrow_mut().take()) {
            hook();
        }
        if cancel.load(Ordering::SeqCst) {
            return Ok(false);
        }
        target.verify()?;
        let tmp = self.tmp.take().expect("published once");
        if let Err(e) = fs::rename(tmp.path(), target.path()) {
            self.tmp = Some(tmp);
            return Err(e);
        }
        tmp.published();
        Ok(true)
    }
}

impl Drop for PlainTemp {
    fn drop(&mut self) {
        if self.tmp.is_some() {
            let _ = self.file.set_len(0);
        }
    }
}

/// Creates a fresh 0600 temp with `prefix` in `target`'s folder, after checking the
/// folder, and strips every inherited ACL entry from it before the caller writes a byte
/// (findings 40 and 81, 04 §4b). A strip failure removes the temp and is a plain
/// permission error (no new wording; the caller's ordinary failure path shows it).
pub fn create_temp(target: &ChosenTarget, prefix: &str) -> io::Result<PlainTemp> {
    use std::os::unix::fs::OpenOptionsExt as _;
    target.verify()?;
    let tmp_path = temp_path(target.dir(), prefix);
    let file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp_path)?;
    // Ours from here: removed on every way out but the rename (I-20).
    let temp = PlainTemp {
        file,
        tmp: Some(TempFile::new(tmp_path)),
    };
    if strip_acl(&temp.file).is_err() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(temp)
}

fn strip_acl(file: &fs::File) -> io::Result<()> {
    #[cfg(test)]
    if test_hooks::FAIL_STRIP.with(std::cell::Cell::get) {
        return Err(io::Error::other("test: strip failed"));
    }
    vault_macos::strip_acl(file)
}

/// Thread-local test hooks (the gpui test executor runs background work on the test
/// thread).
#[cfg(test)]
pub mod test_hooks {
    use std::cell::{Cell, RefCell};

    /// [`ON_MARK`]'s hook.
    pub type MarkHook = Box<dyn FnMut(&std::path::Path)>;

    thread_local! {
        /// Runs once inside the next [`super::PlainTemp::publish`], before its folder
        /// check.
        pub static BEFORE_PUBLISH: RefCell<Option<Box<dyn FnOnce()>>> = RefCell::new(None);
        /// Makes every ACL strip fail.
        pub static FAIL_STRIP: Cell<bool> = const { Cell::new(false) };
        /// The temp paths [`super::PlainTemp::mark_quarantined`] was called for.
        pub static MARKED: RefCell<Vec<std::path::PathBuf>> = const { RefCell::new(Vec::new()) };
        /// Runs at every quarantine mark with the temp's path (until cleared).
        pub static ON_MARK: RefCell<Option<MarkHook>> = RefCell::new(None);
        /// Makes every quarantine mark fail with this kind.
        pub static FAIL_MARK: Cell<Option<std::io::ErrorKind>> = const { Cell::new(None) };
    }

    /// Takes the temp paths marked so far.
    pub fn take_marked() -> Vec<std::path::PathBuf> {
        MARKED.with(|m| std::mem::take(&mut *m.borrow_mut()))
    }

    /// Marks fail with `kind` until the guard drops.
    pub fn fail_mark(kind: std::io::ErrorKind) -> impl Drop {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                FAIL_MARK.with(|f| f.set(None));
            }
        }
        FAIL_MARK.with(|f| f.set(Some(kind)));
        Reset
    }

    pub fn before_publish(hook: impl FnOnce() + 'static) {
        BEFORE_PUBLISH.with(|h| *h.borrow_mut() = Some(Box::new(hook)));
    }

    /// Strip failures on until the guard drops.
    pub fn fail_strip() -> impl Drop {
        struct Reset;
        impl Drop for Reset {
            fn drop(&mut self) {
                FAIL_STRIP.with(|f| f.set(false));
            }
        }
        FAIL_STRIP.with(|f| f.set(true));
        Reset
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs::File;

    fn age(path: &Path, by: Duration) {
        let t = SystemTime::now() - by;
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }

    #[test]
    fn only_the_exact_pattern_is_ours() {
        for ok in [
            ".vault-export-0123abcd.tmp",
            ".vault-save-ffffffff.tmp",
            ".vault-save-00000000.tmp",
            ".vault-attach-0123456789abcdef.tmp",
        ] {
            assert!(is_own_temp(OsStr::new(ok)), "{ok}");
        }
        for no in [
            ".vault-export-0123ABCD.tmp",
            ".vault-export-0123abc.tmp",
            ".vault-export-0123abcde.tmp",
            ".vault-export-0123abcd.tmp.csv",
            "vault-export-0123abcd.tmp",
            ".vault-save-0123abcd.TMP",
            ".vault-save-0123abcg.tmp",
            ".vault-other-0123abcd.tmp",
            "Vault.csv",
            ".vault-save-.tmp",
            ".vault-attach-0123abcd.tmp",
            ".vault-attach-0123456789ABCDEF.tmp",
            ".vault-attach-0123456789abcde.tmp",
            ".vault-attach-0123456789abcdef0.tmp",
            ".vault-attach-0123456789abcdeg.tmp",
            ".vault-attach-0123456789abcdef.TMP",
            ".vault-save-0123456789abcdef.tmp",
        ] {
            assert!(!is_own_temp(OsStr::new(no)), "{no}");
        }
        let made = temp_path(Path::new("/x"), SAVE_PREFIX);
        assert!(is_own_temp(made.file_name().unwrap()), "{made:?}");
        assert_eq!(made.parent(), Some(Path::new("/x")));
    }

    #[test]
    fn remembered_dirs_are_deduplicated_and_capped() {
        let mut list = Vec::new();
        for i in 0..MAX_DIRS + 4 {
            assert!(remember(&mut list, PathBuf::from(format!("/d/{i}"))));
        }
        assert_eq!(list.len(), MAX_DIRS);
        assert!(!remember(
            &mut list,
            PathBuf::from(format!("/d/{}", MAX_DIRS + 3))
        ));
        assert!(remember(&mut list, PathBuf::from("/d/10")));
        assert_eq!(list[0], Path::new("/d/10"));
        assert_eq!(list.iter().filter(|d| d.ends_with("10")).count(), 1);
        assert_eq!(list.len(), MAX_DIRS);
        assert_eq!(
            dir_of(Path::new("/Users/a/Downloads/Vault.csv")),
            Some(PathBuf::from("/Users/a/Downloads"))
        );
        assert_eq!(dir_of(Path::new("Vault.csv")), None, "relative");
    }

    /// Old matching files go; a fresh one, other names, a link (and its target), a
    /// folder and anything below it stay.
    #[test]
    fn sweep_deletes_only_old_own_temps() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("out");
        fs::create_dir(&dir).unwrap();
        let old_export = dir.join(".vault-export-0000abcd.tmp");
        let old_save = dir.join(".vault-save-1234abcd.tmp");
        let fresh = dir.join(".vault-save-99999999.tmp");
        let other = dir.join(".vault-other-0000abcd.tmp");
        let user = dir.join("Vault.csv");
        let old_attach = dir.join(".vault-attach-0123456789abcdef.tmp");
        let fresh_attach = dir.join(".vault-attach-fedcba9876543210.tmp");
        for p in [
            &old_export,
            &old_save,
            &fresh,
            &other,
            &user,
            &old_attach,
            &fresh_attach,
        ] {
            fs::write(p, "plain").unwrap();
        }
        // A link with our name, pointing at an old file outside the folder.
        let target = root.path().join("target.txt");
        fs::write(&target, "keep").unwrap();
        let link = dir.join(".vault-export-11111111.tmp");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        // A folder with our name, holding an old file with our name.
        let sub = dir.join(".vault-save-22222222.tmp");
        fs::create_dir(&sub).unwrap();
        let inner = sub.join(".vault-save-33333333.tmp");
        fs::write(&inner, "plain").unwrap();
        let old = STALE_AFTER + Duration::from_secs(5);
        for p in [
            &old_export,
            &old_save,
            &other,
            &user,
            &target,
            &inner,
            &old_attach,
        ] {
            age(p, old);
        }
        age(&fresh, STALE_AFTER - Duration::from_secs(60));
        age(&fresh_attach, STALE_AFTER - Duration::from_secs(60));

        let uid = current_uid().unwrap();
        // Another owner: nothing goes.
        assert_eq!(sweep_dir(&dir, SystemTime::now(), uid.wrapping_add(1)), 0);
        assert!(old_export.exists());
        // A link to the folder is not swept through.
        let dir_link = root.path().join("out-link");
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
        assert_eq!(sweep_dir(&dir_link, SystemTime::now(), uid), 0);
        assert!(old_export.exists());

        assert_eq!(sweep(std::slice::from_ref(&dir), SystemTime::now()), 3);
        assert!(!old_export.exists() && !old_save.exists() && !old_attach.exists());
        for p in [&fresh, &other, &user, &target, &inner, &fresh_attach] {
            assert!(p.exists(), "{p:?}");
        }
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        // Missing folders are skipped.
        assert_eq!(
            sweep_dir(&root.path().join("gone"), SystemTime::now(), uid),
            0
        );
    }

    #[test]
    fn temp_file_is_removed_unless_published() {
        let dir = tempfile::tempdir().unwrap();
        let path = temp_path(dir.path(), EXPORT_PREFIX);
        fs::write(&path, "x").unwrap();
        drop(TempFile::new(path.clone()));
        assert!(!path.exists());
        fs::write(&path, "x").unwrap();
        TempFile::new(path.clone()).published();
        assert!(path.exists());
        // A panic between create and rename still removes it.
        let p2 = temp_path(dir.path(), SAVE_PREFIX);
        fs::write(&p2, "x").unwrap();
        let guard_path = p2.clone();
        let result = std::panic::catch_unwind(move || {
            let _temp = TempFile::new(guard_path);
            panic!("reader panicked");
        });
        assert!(result.is_err());
        assert!(!p2.exists());
    }
}
