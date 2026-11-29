//! Plaintext temp files and their sweep (security review 2026-11-28 I-20).
//!
//! The app writes plaintext in two places, both beside the target the user picked in a
//! save panel: the CSV export (`state::write_private`, `<dir>/.vault-export-XXXXXXXX.tmp`)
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
//! through `write_private` too, so its own temps carry the export prefix.)

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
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

/// True only for a name [`temp_path`] makes: a prefix, eight lowercase hex digits, `.tmp`.
pub fn is_own_temp(name: &OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    [EXPORT_PREFIX, SAVE_PREFIX].iter().any(|prefix| {
        name.strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(SUFFIX))
            .is_some_and(|hex| {
                hex.len() == 8 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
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
        for p in [&old_export, &old_save, &fresh, &other, &user] {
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
        for p in [&old_export, &old_save, &other, &user, &target, &inner] {
            age(p, old);
        }
        age(&fresh, STALE_AFTER - Duration::from_secs(60));

        let uid = current_uid().unwrap();
        // Another owner: nothing goes.
        assert_eq!(sweep_dir(&dir, SystemTime::now(), uid.wrapping_add(1)), 0);
        assert!(old_export.exists());
        // A link to the folder is not swept through.
        let dir_link = root.path().join("out-link");
        std::os::unix::fs::symlink(&dir, &dir_link).unwrap();
        assert_eq!(sweep_dir(&dir_link, SystemTime::now(), uid), 0);
        assert!(old_export.exists());

        assert_eq!(sweep(std::slice::from_ref(&dir), SystemTime::now()), 2);
        assert!(!old_export.exists() && !old_save.exists());
        for p in [&fresh, &other, &user, &target, &inner] {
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
