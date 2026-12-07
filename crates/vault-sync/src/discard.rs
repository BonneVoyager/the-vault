//! Deleting a provider's conflicted copy once it is merged (03 §6, owner decision 2026-12-01:
//! "Conflict copy shouldn't exist"). Only the provider patterns are deleted (Dropbox
//! "conflicted copy", iCloud numbered); the caller keeps every other candidate.
//!
//! Conservative by construction (code review 2026-12-01):
//! - a vault file is deleted only after it was renamed to a private hidden name of ours in its
//!   own directory (no-replace) and the bytes under THAT name hash to exactly what was merged;
//!   otherwise it is renamed back (never replacing; if its name was taken meanwhile it stays
//!   under the private name and is logged), so unverified bytes are never deleted and a copy
//!   rewritten or replaced in the meantime is merged again on its next event;
//! - a conflicted package is handled through a directory handle opened (no-follow) before its
//!   `vault.bin` is touched, and every later step (`statat`/`unlinkat`/`openat` relative to
//!   that handle, never a path) stays inside that directory even if its path is swapped for a
//!   symlink meanwhile;
//! - only names this app writes are removed (blobs, quarantined blobs, our tmp files,
//!   `.lock`); anything else stays, with every directory that holds it.

use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rand::RngCore;
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, RenameFlags, fcntl_getfl, fcntl_setfl, fstat,
    openat, renameat_with, statat, unlinkat,
};
use rustix::io::Errno;

use crate::attachments::{
    MAX_DIR_ENTRIES, QUARANTINE_DIR_NAME, is_blob_tmp, is_vault_tmp, parse_blob_name,
    parse_quarantined_name,
};
use crate::error::SyncError;
use crate::package;

/// What [`discard_file`] / [`discard_package`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Discarded {
    /// The copy is gone (deleted now, or already gone).
    Gone,
    /// The vault file is no longer exactly the bytes that were merged (replaced, rewritten in
    /// place, not a regular file, or the package path is no longer a directory): nothing was
    /// deleted.
    Replaced,
    /// The package's vault file was deleted, but this many entries the app does not recognise
    /// (or could not delete) remain, so the directory stays. Without a vault file it is no
    /// longer a conflict candidate.
    Leftovers(usize),
    /// Like [`Discarded::Replaced`], but the changed file could not be renamed back (its name
    /// was taken meanwhile, or the volume has no no-replace rename): it stays under this
    /// private name, which [`recover_leftovers`] puts back for merging at the next start.
    Stranded(PathBuf),
}

/// Delete the per-file conflicted copy `path` if its bytes still hash to `merged`.
pub(crate) fn discard_file(path: &Path, merged: &[u8; 32]) -> Result<Discarded, SyncError> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return Ok(Discarded::Replaced);
    };
    let dir = match open_dir(CWD, parent, false) {
        Ok(fd) => fd,
        Err(e) if e == Errno::NOENT => return Ok(Discarded::Gone),
        Err(e) => return Err(SyncError::io(parent, e.into())),
    };
    Ok(
        match discard_at(dir.as_fd(), name, merged).map_err(|e| SyncError::io(path, e))? {
            Discarded::Stranded(private) => Discarded::Stranded(parent.join(private)),
            other => other,
        },
    )
}

/// Delete the conflicted package directory `dir` whose `vault.bin` was merged with hash
/// `merged` (its referenced blobs already copied into ours). Through a handle on `dir`
/// opened first: its `vault.bin` ([`discard_at`]; on [`Discarded::Replaced`] nothing else is
/// touched), then the regular files named like our own in `attachments/orphaned/`
/// (quarantined blobs, blob tmp files), `attachments/` (blobs, blob tmp files) and the
/// package (`.lock`, `.vault.bin.tmp-*`), each directory removed once empty. Anything else
/// stays, and so does every directory holding it.
pub(crate) fn discard_package(dir: &Path, merged: &[u8; 32]) -> Result<Discarded, SyncError> {
    let fd = match open_dir(CWD, dir, true) {
        Ok(fd) => fd,
        Err(e) if e == Errno::NOENT => return Ok(Discarded::Gone),
        // Swapped for a symlink or a file since the caller's lstat: not ours to touch.
        Err(e) if e == Errno::LOOP || e == Errno::NOTDIR => return Ok(Discarded::Replaced),
        Err(e) => return Err(SyncError::io(dir, e.into())),
    };
    let vault_bin = OsStr::new(package::VAULT_FILE_NAME);
    match discard_at(fd.as_fd(), vault_bin, merged).map_err(|e| SyncError::io(dir, e))? {
        Discarded::Replaced => return Ok(Discarded::Replaced),
        Discarded::Stranded(private) => return Ok(Discarded::Stranded(dir.join(private))),
        Discarded::Gone | Discarded::Leftovers(_) => {}
    }
    after_vault_bin_hook();
    let left = sweep(fd.as_fd(), &PACKAGE);
    if left > 0 {
        return Ok(Discarded::Leftovers(left));
    }
    // The handle's own directory is empty; remove it by name. A path swapped for a symlink
    // meanwhile fails (`rmdir` never follows), so the link and its target stay.
    match fs::remove_dir(dir) {
        Ok(()) => Ok(Discarded::Gone),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Discarded::Gone),
        Err(e) => {
            tracing::info!(path = %dir.display(), error = %e, "merged conflicted package emptied but not removed");
            Ok(Discarded::Leftovers(1))
        }
    }
}

/// `openat(parent, path, O_DIRECTORY [| O_NOFOLLOW])`.
fn open_dir<Fd: AsFd, P: rustix::path::Arg>(
    parent: Fd,
    path: P,
    no_follow: bool,
) -> rustix::io::Result<OwnedFd> {
    let mut flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    if no_follow {
        flags |= OFlags::NOFOLLOW;
    }
    openat(parent, path, flags, Mode::empty())
}

/// The file type of `name` in `dir`, without following a symlink.
fn type_at(dir: BorrowedFd<'_>, name: &OsStr) -> rustix::io::Result<FileType> {
    statat(dir, name, AtFlags::SYMLINK_NOFOLLOW).map(|st| FileType::from_raw_mode(st.st_mode))
}

/// Rename `name` in `dir` to a private hidden name, check those bytes against `merged`, and
/// unlink them, or put them back (see the module docs). [`Discarded::Stranded`] carries the
/// private file name only (the callers join it to the directory).
fn discard_at(dir: BorrowedFd<'_>, name: &OsStr, merged: &[u8; 32]) -> io::Result<Discarded> {
    match type_at(dir, name) {
        Ok(FileType::RegularFile) => {}
        Ok(_) => return Ok(Discarded::Replaced),
        Err(e) if e == Errno::NOENT => return Ok(Discarded::Gone),
        Err(e) => return Err(e.into()),
    }
    let private = private_name(name, rand::rngs::OsRng.next_u64());
    match rename_to_private(dir, name, OsStr::new(&private)) {
        Ok(()) => {}
        Err(e) if e == Errno::NOENT => return Ok(Discarded::Gone),
        Err(e) => return Err(e.into()),
    }
    if hash_matches(dir, OsStr::new(&private), merged) {
        match unlinkat(dir, private.as_str(), AtFlags::empty()) {
            Ok(()) => return Ok(Discarded::Gone),
            Err(e) if e == Errno::NOENT => return Ok(Discarded::Gone),
            Err(e) => {
                // Put it back so it stays a visible candidate (never replacing).
                let _ = rename_exclusive(dir, OsStr::new(&private), dir, name);
                return Err(e.into());
            }
        }
    }
    match rename_exclusive(dir, OsStr::new(&private), dir, name) {
        Ok(()) => Ok(Discarded::Replaced),
        Err(e) => {
            tracing::warn!(name = %name.to_string_lossy(), private = %private, error = %e, "a conflicted copy changed after its merge and could not be put back; left under a private name");
            Ok(Discarded::Stranded(private.into()))
        }
    }
}

/// The marker between the original name and the random hex in a private name.
const PRIVATE_TAG: &str = ".merged-";
/// Hex digits of the random part of a private name.
const PRIVATE_HEX: usize = 16;

/// Stands in for an original name too long to fit in a private name: a Dropbox pattern, so
/// [`recover_leftovers`] still puts such a leftover back as a provider copy (under this name,
/// or the next free `vault N.bin`).
const LONG_NAME_STAND_IN: &str = "vault (conflicted copy).bin";

/// `.<name>.merged-<16 hex>`: hidden (the watcher ignores dot names), random, in the same
/// directory. A name that would push it past [`backup::NAME_MAX`] bytes (a provider's
/// conflicted-copy name can be up to that long itself) is replaced by
/// [`LONG_NAME_STAND_IN`]; the rename back after a failed check still uses the real name.
///
/// [`backup::NAME_MAX`]: crate::backup::NAME_MAX
fn private_name(name: &OsStr, random: u64) -> String {
    let name = name.to_string_lossy();
    let fixed = 1 + PRIVATE_TAG.len() + PRIVATE_HEX;
    let original = if name.len() + fixed <= crate::backup::NAME_MAX {
        &*name
    } else {
        LONG_NAME_STAND_IN
    };
    format!(".{original}{PRIVATE_TAG}{random:016x}")
}

/// The original name inside a private name `.<original>.merged-<16 lowercase hex>`, matched
/// strictly; `None` for anything else.
pub(crate) fn private_original(name: &str) -> Option<&str> {
    let (original, hex) = name.strip_prefix('.')?.rsplit_once(PRIVATE_TAG)?;
    let hex_ok = hex.len() == PRIVATE_HEX
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (hex_ok && !original.is_empty()).then_some(original)
}

/// The atomic no-replace `renameat` only: on a volume without it this fails, and the caller
/// leaves the file where it is rather than risk replacing a newer one.
fn rename_exclusive(
    from_dir: BorrowedFd<'_>,
    from: &OsStr,
    to_dir: BorrowedFd<'_>,
    to: &OsStr,
) -> rustix::io::Result<()> {
    renameat_with(from_dir, from, to_dir, to, RenameFlags::NOREPLACE)
}

/// Rename towards a fresh random private name: no-replace where the volume can, else a
/// plain rename after a check (a 64-bit random name nobody else uses).
fn rename_to_private(dir: BorrowedFd<'_>, from: &OsStr, to: &OsStr) -> rustix::io::Result<()> {
    match rename_exclusive(dir, from, dir, to) {
        Err(e) if e == Errno::NOTSUP || e == Errno::INVAL || e == Errno::NOSYS => {
            if type_at(dir, to).is_ok() {
                return Err(Errno::EXIST);
            }
            rustix::fs::renameat(dir, from, dir, to)
        }
        r => r,
    }
}

/// What [`recover_leftovers`] did.
#[derive(Debug, Default)]
pub(crate) struct Recovered {
    /// Candidates to merge now: per-file copies in our package, or sibling packages whose
    /// `vault.bin` was put back.
    pub(crate) restored: Vec<PathBuf>,
    /// Private files that could not be put back, with the error.
    pub(crate) failed: Vec<(PathBuf, io::Error)>,
    /// The pass stopped at [`MAX_LEFTOVERS_PER_PASS`] after putting at least one back: the
    /// caller runs another pass soon (the watcher's next poll).
    pub(crate) more: bool,
}

/// Most numbered names tried for a leftover whose original name is taken.
const MAX_NUMBERED: u32 = 1000;

/// Leftovers one pass looks at (security scan 2026-12-05 finding 66): a pass runs on
/// `start_watching` (the app's main thread) and after an unlock.
pub(crate) const MAX_LEFTOVERS_PER_PASS: usize = 512;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static RENAMES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Tests only: rename attempts made putting leftovers back, on this thread.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn leftover_renames_for_tests() -> usize {
    RENAMES.with(std::cell::Cell::get)
}

/// [`rename_exclusive`] for putting a leftover back, counted for tests.
fn put_back(
    from_dir: BorrowedFd<'_>,
    from: &OsStr,
    to_dir: BorrowedFd<'_>,
    to: &OsStr,
) -> rustix::io::Result<()> {
    #[cfg(any(test, feature = "test-support"))]
    RENAMES.with(|n| n.set(n.get() + 1));
    rename_exclusive(from_dir, from, to_dir, to)
}

/// Put private leftovers of [`discard_at`] (a crash between its rename and its check, or a
/// [`Discarded::Stranded`] copy) back where the normal candidate path picks them up as a
/// provider's copy, never replacing anything: in our `package`,
/// `.<vault N.bin | vault (… conflicted copy …).bin>.merged-<hex>` goes back to its original
/// name, else to the first free `vault N.bin` (N ≥ 2); in a sibling package of a provider
/// pattern (`<name> N.vault`, `<name> (… conflicted copy …).vault`),
/// `.vault.bin.merged-<hex>` goes back to that package's `vault.bin`, else into our package
/// as the first free `vault N.bin`. Only regular files with a strictly matching name; nothing
/// is followed; each listing reads at most [`MAX_DIR_ENTRIES`] names.
pub(crate) fn recover_leftovers(package: &Path) -> Recovered {
    use crate::watch::{ConflictKind, classify, classify_inner};
    let provider =
        |k: Option<ConflictKind>| matches!(k, Some(ConflictKind::Dropbox | ConflictKind::ICloud));
    let mut out = Recovered::default();
    let Ok(ours) = open_dir(CWD, package, false) else {
        return out;
    };
    // Into our package as the first free `vault N.bin`. The search goes on from where the
    // last one stopped (finding 66: it restarted at 2 for every leftover): within one pass a
    // taken name stays taken.
    let next_n = std::cell::Cell::new(2u32);
    let numbered = |from_dir: BorrowedFd<'_>, name: &OsStr| -> rustix::io::Result<PathBuf> {
        for n in next_n.get()..=MAX_NUMBERED {
            let target = format!("vault {n}.bin");
            match put_back(from_dir, name, ours.as_fd(), OsStr::new(&target)) {
                Ok(()) => {
                    next_n.set(n + 1);
                    return Ok(package.join(target));
                }
                Err(e) if e == Errno::EXIST => continue,
                Err(e) => {
                    next_n.set(n);
                    return Err(e);
                }
            }
        }
        next_n.set(MAX_NUMBERED + 1);
        Err(Errno::EXIST)
    };
    // Leftovers this pass looks at; the rest wait for the next pass.
    let mut budget = MAX_LEFTOVERS_PER_PASS;
    let mut capped = false;
    // Original names first, so a leftover gets its own name back when it is free.
    let mut name_taken = Vec::new();
    for name in list(ours.as_fd()) {
        let Some(original) = name.to_str().and_then(private_original) else {
            continue;
        };
        if !provider(classify_inner(original))
            || !matches!(type_at(ours.as_fd(), &name), Ok(FileType::RegularFile))
        {
            continue;
        }
        if budget == 0 {
            capped = true;
            break;
        }
        budget -= 1;
        match put_back(ours.as_fd(), &name, ours.as_fd(), OsStr::new(original)) {
            Ok(()) => out.restored.push(package.join(original)),
            Err(e) if e == Errno::EXIST => name_taken.push(name),
            Err(e) => out.failed.push((package.join(&name), e.into())),
        }
    }
    for name in name_taken {
        match numbered(ours.as_fd(), &name) {
            Ok(p) => out.restored.push(p),
            Err(e) => out.failed.push((package.join(&name), e.into())),
        }
    }
    let done = |mut out: Recovered, capped: bool| {
        out.more = capped && !out.restored.is_empty();
        out
    };
    let (Some(parent), Some(own)) = (package.parent(), package.file_name()) else {
        return done(out, capped);
    };
    let own = own.to_string_lossy();
    let Ok(parent_fd) = open_dir(CWD, parent, false) else {
        return done(out, capped);
    };
    let vault_bin = OsStr::new(package::VAULT_FILE_NAME);
    for sibling in list(parent_fd.as_fd()) {
        if capped {
            break;
        }
        if !sibling
            .to_str()
            .is_some_and(|s| provider(classify(s, &own)))
        {
            continue;
        }
        let Ok(sib) = open_dir(parent_fd.as_fd(), sibling.as_os_str(), true) else {
            continue;
        };
        for name in list(sib.as_fd()) {
            if name.to_str().and_then(private_original) != Some(package::VAULT_FILE_NAME)
                || !matches!(type_at(sib.as_fd(), &name), Ok(FileType::RegularFile))
            {
                continue;
            }
            if budget == 0 {
                capped = true;
                break;
            }
            budget -= 1;
            let back = match put_back(sib.as_fd(), &name, sib.as_fd(), vault_bin) {
                Ok(()) => Ok(parent.join(&sibling)),
                Err(e) if e == Errno::EXIST => numbered(sib.as_fd(), &name),
                Err(e) => Err(e),
            };
            match back {
                Ok(p) => out.restored.push(p),
                Err(e) => out
                    .failed
                    .push((parent.join(&sibling).join(&name), e.into())),
            }
        }
    }
    done(out, capped)
}

/// At most [`MAX_DIR_ENTRIES`] names in `dir` (without `.` and `..`); empty on error.
fn list(dir: BorrowedFd<'_>) -> Vec<std::ffi::OsString> {
    let Ok(listing) = Dir::read_from(dir) else {
        return Vec::new();
    };
    listing
        .filter_map(Result::ok)
        .map(|e| OsStr::from_bytes(e.file_name().to_bytes()).to_owned())
        .filter(|n| n != "." && n != "..")
        .take(MAX_DIR_ENTRIES)
        .collect()
}

/// Whether `name` in `dir` is a regular file (never followed) whose bytes hash to `merged`.
fn hash_matches(dir: BorrowedFd<'_>, name: &OsStr, merged: &[u8; 32]) -> bool {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let Ok(fd) = openat(dir, name, flags, Mode::empty()) else {
        return false;
    };
    let Ok(st) = fstat(&fd) else { return false };
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return false;
    }
    // O_NONBLOCK only guarded the open (a FIFO); a regular file reads normally.
    if fcntl_getfl(&fd)
        .and_then(|f| fcntl_setfl(&fd, f.difference(OFlags::NONBLOCK)))
        .is_err()
    {
        return false;
    }
    let cap = crate::synced::MAX_VAULT_FILE_SIZE;
    let mut bytes = Vec::new();
    if File::from(fd)
        .take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() as u64 > cap
    {
        return false;
    }
    blake3::hash(&bytes).as_bytes() == merged
}

/// Which names one directory level of a conflicted package may lose, and the one
/// subdirectory swept (and removed when empty) before it.
struct Level {
    ours: fn(&str) -> bool,
    sub: Option<(&'static str, &'static Level)>,
}

const ORPHANED: Level = Level {
    ours: |n| parse_quarantined_name(n).is_some() || is_blob_tmp(n),
    sub: None,
};
const ATTACHMENTS: Level = Level {
    ours: |n| parse_blob_name(n).is_some() || is_blob_tmp(n),
    sub: Some((QUARANTINE_DIR_NAME, &ORPHANED)),
};
const PACKAGE: Level = Level {
    ours: |n| n == package::LOCK_FILE_NAME || is_vault_tmp(n),
    sub: Some((package::ATTACHMENTS_DIR, &ATTACHMENTS)),
};

/// Remove the regular files in the directory `dir` that `level` recognises, after sweeping
/// (and removing once empty) its subdirectory. Returns how many entries remain. Every step is
/// relative to `dir`; nothing is followed; at most [`MAX_DIR_ENTRIES`] names are read (the
/// rest count as left).
fn sweep(dir: BorrowedFd<'_>, level: &Level) -> usize {
    if let Some((name, sub)) = level.sub {
        // Absent, a symlink or not a directory: left alone (counted below if present).
        if let Ok(fd) = open_dir(dir, name, true)
            && sweep(fd.as_fd(), sub) == 0
        {
            // Fails (and the entry then counts below) if something arrived meanwhile.
            let _ = unlinkat(dir, name, AtFlags::REMOVEDIR);
        }
    }
    let Ok(listing) = Dir::read_from(dir) else {
        return 1;
    };
    let mut names = Vec::new();
    let mut left = 0;
    for entry in listing {
        let Ok(entry) = entry else {
            left += 1;
            continue;
        };
        let name = OsStr::from_bytes(entry.file_name().to_bytes()).to_owned();
        if name == "." || name == ".." {
            continue;
        }
        if names.len() == MAX_DIR_ENTRIES {
            left += 1;
            break;
        }
        names.push(name);
    }
    for name in names {
        let ours = name.to_str().is_some_and(level.ours)
            && matches!(type_at(dir, &name), Ok(FileType::RegularFile));
        if !ours {
            left += 1;
            continue;
        }
        match unlinkat(dir, name.as_os_str(), AtFlags::empty()) {
            Ok(()) => {}
            Err(e) if e == Errno::NOENT => {}
            Err(e) => {
                tracing::warn!(name = %name.to_string_lossy(), error = %e, "could not delete a file of a merged conflicted package");
                left += 1;
            }
        }
    }
    left
}

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static AFTER_VAULT_BIN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Tests only: run `f` once, on this thread, inside the next conflicted-package deletion,
/// right after its `vault.bin` was deleted and before anything else in it is touched.
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn after_next_conflict_vault_discard_for_tests(f: impl FnOnce() + 'static) {
    AFTER_VAULT_BIN.with(|h| *h.borrow_mut() = Some(Box::new(f)));
}

#[cfg(any(test, feature = "test-support"))]
fn after_vault_bin_hook() {
    if let Some(f) = AFTER_VAULT_BIN.with(|h| h.borrow_mut().take()) {
        f();
    }
}

#[cfg(not(any(test, feature = "test-support")))]
fn after_vault_bin_hook() {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watch::{ConflictKind, classify_inner};
    use vault_core::Uuid;
    use vault_core::attachment::blob_file_name;

    fn hash_of(path: &Path) -> [u8; 32] {
        *blake3::hash(&fs::read(path).unwrap()).as_bytes()
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut n: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        n.sort();
        n
    }

    #[test]
    fn a_file_goes_only_while_it_holds_the_merged_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join("vault 2.bin");
        fs::write(&copy, b"merged").unwrap();
        let merged = hash_of(&copy);
        // Replaced by another file (new inode): kept.
        let tmp = dir.path().join("tmp");
        fs::write(&tmp, b"newer!").unwrap();
        fs::rename(&tmp, &copy).unwrap();
        assert_eq!(discard_file(&copy, &merged).unwrap(), Discarded::Replaced);
        assert_eq!(fs::read(&copy).unwrap(), b"newer!");
        // Rewritten in place, same inode and same size: kept.
        fs::write(&copy, b"merged").unwrap();
        let merged = hash_of(&copy);
        let ino = fs::metadata(&copy).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&copy)
            .and_then(|mut f| std::io::Write::write_all(&mut f, b"MERGED"))
            .unwrap();
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&fs::metadata(&copy).unwrap()),
            std::os::unix::fs::MetadataExt::ino(&ino)
        );
        assert_eq!(discard_file(&copy, &merged).unwrap(), Discarded::Replaced);
        assert_eq!(fs::read(&copy).unwrap(), b"MERGED");
        assert_eq!(names(dir.path()), ["vault 2.bin"], "no private name left");
        // A symlink under the name: kept, target untouched.
        fs::remove_file(&copy).unwrap();
        fs::write(&tmp, b"merged").unwrap();
        std::os::unix::fs::symlink(&tmp, &copy).unwrap();
        assert_eq!(discard_file(&copy, &merged).unwrap(), Discarded::Replaced);
        assert_eq!(fs::read(&tmp).unwrap(), b"merged");
        fs::remove_file(&copy).unwrap();
        // The merged bytes: deleted; gone stays gone.
        fs::write(&copy, b"merged").unwrap();
        assert_eq!(discard_file(&copy, &merged).unwrap(), Discarded::Gone);
        assert!(!copy.exists());
        assert_eq!(discard_file(&copy, &merged).unwrap(), Discarded::Gone);
        assert_eq!(names(dir.path()), ["tmp"]);
    }

    #[test]
    fn private_names_are_matched_strictly() {
        let ok = ".vault 2.bin.merged-0123456789abcdef";
        assert_eq!(private_original(ok), Some("vault 2.bin"));
        assert_eq!(
            private_original(".vault.bin.merged-ffffffffffffffff"),
            Some("vault.bin")
        );
        for bad in [
            "vault 2.bin.merged-0123456789abcdef",
            ".vault 2.bin.merged-0123456789ABCDEF",
            ".vault 2.bin.merged-0123456789abcde",
            ".vault 2.bin.merged-0123456789abcdef0",
            ".vault 2.bin.merged-0123456789abcdeg",
            "..merged-0123456789abcdef",
            ".vault 2.bin.merged0123456789abcdef",
            ".vault 2.bin.tmp-0123456789abcdef",
        ] {
            assert_eq!(private_original(bad), None, "{bad}");
        }
    }

    /// A conflicted-copy name too long to carry into a private name (external scan
    /// 2026-12-04): the private name uses a stand-in, the copy is still deleted, a changed one
    /// goes back under its real name, and a stranded one is recovered as a provider copy.
    #[test]
    fn long_copy_names_get_a_private_name_that_fits() {
        let fixed = 1 + PRIVATE_TAG.len() + PRIVATE_HEX;
        let at_limit = format!("vault ({} conflicted copy).bin", "m".repeat(255 - 28));
        assert_eq!(at_limit.len(), 255);
        for (name, kept) in [
            ("vault 2.bin".to_owned(), true),
            (
                format!("vault ({}).bin", "m".repeat(255 - fixed - 12)),
                true,
            ),
            (
                format!("vault ({}).bin", "m".repeat(255 - fixed - 11)),
                false,
            ),
            (at_limit.clone(), false),
        ] {
            let private = private_name(OsStr::new(&name), u64::MAX);
            assert!(private.len() <= crate::backup::NAME_MAX, "{name}");
            let original = private_original(&private).unwrap();
            assert_eq!(original == name, kept, "{name}");
            if !kept {
                assert_eq!(original, LONG_NAME_STAND_IN);
                assert_eq!(classify_inner(original), Some(ConflictKind::Dropbox));
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let copy = dir.path().join(&at_limit);
        fs::write(&copy, b"merged").unwrap();
        let merged = hash_of(&copy);
        assert_eq!(discard_file(&copy, &merged).unwrap(), Discarded::Gone);
        assert!(names(dir.path()).is_empty());
        fs::write(&copy, b"newer").unwrap();
        assert_eq!(discard_file(&copy, &merged).unwrap(), Discarded::Replaced);
        assert_eq!(names(dir.path()), std::slice::from_ref(&at_limit));

        // A leftover under the stand-in (a crash between rename and check) comes back as a
        // provider copy.
        let pkg = dir.path().join("test.vault");
        fs::create_dir(&pkg).unwrap();
        fs::write(pkg.join(private_name(OsStr::new(&at_limit), 7)), b"x").unwrap();
        let r = recover_leftovers(&pkg);
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        assert_eq!(r.restored, [pkg.join(LONG_NAME_STAND_IN)]);
    }

    /// Leftovers of ours go back (never replacing) where the candidate scan finds them as
    /// provider copies; anything else, however similar, is not touched.
    #[test]
    fn leftovers_are_put_back_and_lookalikes_are_not() {
        let dir = tempfile::tempdir().unwrap();
        let ours = dir.path().join("test.vault");
        fs::create_dir(&ours).unwrap();
        fs::write(ours.join("vault.bin"), b"primary").unwrap();
        let hex = "0123456789abcdef";
        // Original name free: back under it. Original taken: the next numbered name.
        fs::write(ours.join(format!(".vault 2.bin.merged-{hex}")), b"a").unwrap();
        fs::write(ours.join("vault (x's conflicted copy).bin"), b"taken").unwrap();
        fs::write(
            ours.join(format!(".vault (x's conflicted copy).bin.merged-{hex}")),
            b"b",
        )
        .unwrap();
        // Lookalikes: wrong hex, a user-made original, a symlink, a non-hidden name.
        let lookalikes = [
            format!(".vault 3.bin.merged-{}", "0123456789ABCDEF"),
            format!(".vault-before-import.bin.merged-{hex}"),
            format!(".notes.merged-{hex}"),
            format!("vault 4.bin.merged-{hex}"),
        ];
        for l in &lookalikes {
            fs::write(ours.join(l), b"x").unwrap();
        }
        let target = dir.path().join("elsewhere");
        fs::write(&target, b"t").unwrap();
        std::os::unix::fs::symlink(&target, ours.join(format!(".vault 5.bin.merged-{hex}")))
            .unwrap();
        // Sibling packages: one with its vault.bin free, one where it is taken, one that is
        // not a provider pattern.
        let free = dir.path().join("test 2.vault");
        let taken = dir.path().join("test (x's conflicted copy).vault");
        let user = dir.path().join("Test copy.vault");
        for p in [&free, &taken, &user] {
            fs::create_dir(p).unwrap();
            fs::write(p.join(format!(".vault.bin.merged-{hex}")), b"pkg").unwrap();
        }
        fs::write(taken.join("vault.bin"), b"newer").unwrap();

        let r = recover_leftovers(&ours);
        assert!(r.failed.is_empty(), "{:?}", r.failed);
        let mut restored = r.restored.clone();
        restored.sort();
        let mut want = vec![
            ours.join("vault 2.bin"),
            ours.join("vault 3.bin"),
            ours.join("vault 4.bin"),
            free.clone(),
        ];
        want.sort();
        // `vault 2.bin` came back under its own name, so the two numbered ones are 3 and 4.
        assert_eq!(restored, want);
        assert_eq!(fs::read(ours.join("vault 2.bin")).unwrap(), b"a");
        assert_eq!(fs::read(free.join("vault.bin")).unwrap(), b"pkg");
        assert_eq!(fs::read(taken.join("vault.bin")).unwrap(), b"newer");
        assert!(!taken.join(format!(".vault.bin.merged-{hex}")).exists());
        assert!(user.join(format!(".vault.bin.merged-{hex}")).exists());
        for l in &lookalikes {
            assert_eq!(fs::read(ours.join(l)).unwrap(), b"x", "{l}");
        }
        assert!(
            fs::symlink_metadata(ours.join(format!(".vault 5.bin.merged-{hex}")))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&target).unwrap(), b"t");
    }

    /// A hard-linked copy: only its own name goes; the other link keeps the bytes.
    #[test]
    fn a_hard_linked_copy_loses_only_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let keep = dir.path().join("keep.bin");
        fs::write(&keep, b"merged").unwrap();
        let copy = dir.path().join("vault 2.bin");
        fs::hard_link(&keep, &copy).unwrap();
        assert_eq!(
            discard_file(&copy, &hash_of(&keep)).unwrap(),
            Discarded::Gone
        );
        assert_eq!(fs::read(&keep).unwrap(), b"merged");
        assert_eq!(names(dir.path()), ["keep.bin"]);
    }

    #[test]
    fn a_package_loses_only_what_we_recognise() {
        let dir = tempfile::tempdir().unwrap();
        let pkg = dir.path().join("test 2.vault");
        let att = pkg.join("attachments");
        let q = att.join(QUARANTINE_DIR_NAME);
        fs::create_dir_all(&q).unwrap();
        fs::write(pkg.join("vault.bin"), b"merged").unwrap();
        fs::write(pkg.join(".lock"), b"").unwrap();
        fs::write(pkg.join(".vault.bin.tmp-0011aabb"), b"t").unwrap();
        let id = Uuid::from_u128(7);
        fs::write(att.join(blob_file_name(id)), b"blob").unwrap();
        fs::write(q.join(format!("{}.2", blob_file_name(id))), b"q").unwrap();
        let merged = hash_of(&pkg.join("vault.bin"));
        assert_eq!(discard_package(&pkg, &merged).unwrap(), Discarded::Gone);
        assert!(!pkg.exists());

        // Unknown entries stay, with every directory that holds them.
        fs::create_dir_all(pkg.join("backups")).unwrap();
        fs::create_dir_all(&att).unwrap();
        fs::write(pkg.join("vault.bin"), b"merged").unwrap();
        fs::write(att.join(blob_file_name(id)), b"blob").unwrap();
        fs::write(att.join("notes.txt"), b"keep").unwrap();
        let outside = dir.path().join("outside.bin");
        fs::write(&outside, b"outside").unwrap();
        std::os::unix::fs::symlink(&outside, pkg.join("link")).unwrap();
        assert_eq!(
            discard_package(&pkg, &merged).unwrap(),
            Discarded::Leftovers(3)
        );
        assert_eq!(names(&pkg), ["attachments", "backups", "link"]);
        assert_eq!(names(&att), ["notes.txt"]);
        assert_eq!(fs::read(&outside).unwrap(), b"outside");

        // A replaced vault.bin: nothing at all is deleted.
        fs::write(att.join(blob_file_name(id)), b"blob").unwrap();
        fs::write(pkg.join("vault.bin"), b"newer!").unwrap();
        assert_eq!(discard_package(&pkg, &merged).unwrap(), Discarded::Replaced);
        assert!(att.join(blob_file_name(id)).exists());
        assert_eq!(fs::read(pkg.join("vault.bin")).unwrap(), b"newer!");
    }

    /// The package path swapped for a symlink to another package right after its `vault.bin`
    /// went: the sweep stays in the directory it opened, so the other package's blobs stay.
    #[test]
    fn a_package_swapped_for_a_symlink_mid_delete_cannot_reach_elsewhere() {
        let dir = tempfile::tempdir().unwrap();
        let ours = dir.path().join("test.vault");
        fs::create_dir_all(ours.join("attachments")).unwrap();
        let id = Uuid::from_u128(9);
        let our_blob = ours.join("attachments").join(blob_file_name(id));
        fs::write(&our_blob, b"ours").unwrap();
        fs::write(ours.join(".lock"), b"").unwrap();

        let pkg = dir.path().join("test 2.vault");
        fs::create_dir_all(pkg.join("attachments")).unwrap();
        fs::write(pkg.join("vault.bin"), b"merged").unwrap();
        fs::write(pkg.join("attachments").join(blob_file_name(id)), b"theirs").unwrap();
        let merged = hash_of(&pkg.join("vault.bin"));
        let (moved, ours2, pkg2) = (dir.path().join("moved"), ours.clone(), pkg.clone());
        after_next_conflict_vault_discard_for_tests(move || {
            fs::rename(&pkg2, &moved).unwrap();
            std::os::unix::fs::symlink(&ours2, &pkg2).unwrap();
        });
        let out = discard_package(&pkg, &merged).unwrap();
        assert_eq!(out, Discarded::Leftovers(1), "the symlink is not removed");
        assert_eq!(fs::read(&our_blob).unwrap(), b"ours");
        assert!(ours.join(".lock").exists());
        assert!(fs::symlink_metadata(&pkg).unwrap().file_type().is_symlink());
        // The directory it opened was swept (and is empty now) wherever it moved.
        assert!(names(&dir.path().join("moved")).is_empty());
    }
}
