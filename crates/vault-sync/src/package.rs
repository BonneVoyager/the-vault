//! The vault package layout (03 §1): a `<name>.vault/` directory holding the vault file, the
//! attachment blobs.
//!
//! ```text
//! <name>.vault/
//!   vault.bin                       the vault file (01)
//!   attachments/<id hex>.bin        immutable blobs (03 §1.1)
//!   backups/                        from builds before 2026-12-01; ignored (backups are local:
//!                                   `<backups root>/<vault id>/`)
//!   .vault.bin.tmp-<8 hex>          transient
//!   .lock                           advisory save lock (03 §2), empty
//! ```

use std::borrow::Cow;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use unicode_normalization::{UnicodeNormalization, is_nfc};
use zeroize::Zeroizing;

use crate::error::SyncError;

/// File name of the vault file inside a package.
pub const VAULT_FILE_NAME: &str = "vault.bin";
/// Attachment blobs directory inside a package.
pub(crate) const ATTACHMENTS_DIR: &str = "attachments";
/// Backups directory inside a package, from builds before 2026-12-01: never read or written
/// (backups are local now); it only still marks a folder as a package for `repair_package_at`.
pub(crate) const BACKUPS_DIR: &str = "backups";
/// Extension of a package directory.
pub(crate) const PACKAGE_EXT: &str = ".vault";

/// `<package>/vault.bin`.
pub(crate) fn vault_file(package: &Path) -> PathBuf {
    package.join(VAULT_FILE_NAME)
}

/// Advisory lock file inside a package (03 §2).
pub(crate) const LOCK_FILE_NAME: &str = ".lock";

/// `<package>/.lock`.
pub(crate) fn lock_file(package: &Path) -> PathBuf {
    package.join(LOCK_FILE_NAME)
}

/// `<package>/attachments`.
pub(crate) fn attachments_dir(package: &Path) -> PathBuf {
    package.join(ATTACHMENTS_DIR)
}

/// The last path component (`test.vault`); `vault` if there is none.
pub(crate) fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "vault".to_owned())
}

/// `<name>` in `<name>.vault`; the whole directory name if it lacks the extension.
pub(crate) fn vault_name(package: &Path) -> String {
    let f = file_name(package);
    match f.strip_suffix(PACKAGE_EXT) {
        Some(n) if !n.is_empty() => n.to_owned(),
        _ => f,
    }
}

/// `s` in Unicode NFC. Cloud providers may deliver a name in another normalisation form (NFD)
/// than the one we wrote, so every comparison of names goes through this; nothing on disk is
/// ever renamed.
pub(crate) fn nfc(s: &str) -> Cow<'_, str> {
    if is_nfc(s) {
        Cow::Borrowed(s)
    } else {
        Cow::Owned(s.nfc().collect())
    }
}

/// Comparison key for a name that matches case-insensitively (like the default APFS volume)
/// and normalisation-insensitively: NFC, Unicode lowercase, NFC again (lowercasing can
/// decompose).
pub(crate) fn fold_name(s: &str) -> String {
    nfc(&nfc(s).to_lowercase()).into_owned()
}

/// Whether two path components are equal after NFC (case-sensitive). Non-UTF-8 components
/// compare byte-wise.
pub(crate) fn same_component(a: &OsStr, b: &OsStr) -> bool {
    a == b
        || match (a.to_str(), b.to_str()) {
            (Some(a), Some(b)) => nfc(a) == nfc(b),
            _ => false,
        }
}

/// [`Path::strip_prefix`] with components compared by [`same_component`]. The remainder
/// keeps `path`'s own spelling.
pub(crate) fn strip_prefix_nfc<'a>(path: &'a Path, prefix: &Path) -> Option<&'a Path> {
    let mut rest = path.components();
    for want in prefix.components() {
        let got = rest.next()?;
        if !same_component(got.as_os_str(), want.as_os_str()) {
            return None;
        }
    }
    Some(rest.as_path())
}

/// Identity of a path for bookkeeping (dedupe sets, per-path reports): the path in NFC, so
/// the spellings a watcher event and a directory listing deliver count as one. Only for
/// keys; file operations use the path as received.
pub(crate) fn path_key(path: &Path) -> PathBuf {
    match path.to_str() {
        Some(s) => PathBuf::from(nfc(s).into_owned()),
        None => path.to_owned(),
    }
}

fn dir_builder() -> fs::DirBuilder {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
}

/// Create `dir` (0700); [`SyncError::AlreadyExists`] if anything is already at that path.
pub(crate) fn create_new_dir(dir: &Path) -> Result<(), SyncError> {
    match dir_builder().create(dir) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            Err(SyncError::AlreadyExists(dir.to_owned()))
        }
        Err(e) => Err(SyncError::io(dir, e)),
    }
}

/// Whether `dir` (a package subdirectory: `attachments/`, `backups/`) exists as a real
/// directory. `Ok(false)` if nothing is there; [`SyncError::UnsafePackageDir`] if a symlink
/// (never followed: it could redirect writes, listing and deletion outside the package) or
/// anything other than a directory is there.
pub(crate) fn check_dir(dir: &Path) -> Result<bool, SyncError> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_dir() => Ok(true),
        Ok(_) => Err(SyncError::UnsafePackageDir(dir.to_owned())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
        Err(e) => Err(SyncError::io(dir, e)),
    }
}

/// Create `dir` (0700) if needed; refuses a symlink or non-directory there (see
/// [`check_dir`]).
pub(crate) fn ensure_dir(dir: &Path) -> Result<(), SyncError> {
    if check_dir(dir)? {
        return Ok(());
    }
    match dir_builder().create(dir) {
        Ok(()) => Ok(()),
        // Raced with another creator: accept only a real directory.
        Err(e) if e.kind() == ErrorKind::AlreadyExists => check_dir(dir).and_then(|real| {
            if real {
                Ok(())
            } else {
                Err(SyncError::io(dir, e))
            }
        }),
        Err(e) => Err(SyncError::io(dir, e)),
    }
}

/// `(dev, ino)` of the real directory at `path` (security scan 2026-12-05 finding 23): `None`
/// when nothing is there, a symlink (never followed), anything other than a directory, or
/// the `lstat` fails.
pub(crate) fn dir_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path)
        .ok()
        .filter(|m| m.file_type().is_dir())
        .map(|m| (m.dev(), m.ino()))
}

/// `O_NOFOLLOW | O_NONBLOCK` for opening a package entry: a final symlink fails with ELOOP
/// instead of being followed, and a FIFO planted under a vault file's name cannot block the
/// open.
pub(crate) fn no_follow_flags() -> i32 {
    use rustix::fs::OFlags;
    // The flag bits are small positive values on every target; the cast cannot truncate.
    (OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32
}

/// Marker payload of the `io::Error` [`check_regular`] returns.
#[derive(Debug)]
struct NotRegularFile;

impl std::fmt::Display for NotRegularFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("not a regular file")
    }
}

impl std::error::Error for NotRegularFile {}

/// `fstat` the open handle and refuse anything but a regular file.
pub(crate) fn check_regular(file: &File) -> io::Result<fs::Metadata> {
    let meta = file.metadata()?;
    if meta.file_type().is_file() {
        Ok(meta)
    } else {
        Err(io::Error::new(ErrorKind::InvalidInput, NotRegularFile))
    }
}

/// Open an existing file inside a package for reading, never through a final symlink
/// (`O_NOFOLLOW`), and only if the handle is a regular file. Reads then go through this one
/// handle, so a link or swap after the open cannot redirect them. A symlink or non-regular
/// file is an error for which [`is_unsafe_entry`] holds.
pub(crate) fn open_regular(path: &Path) -> io::Result<File> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(no_follow_flags())
        .open(path)?;
    check_regular(&file)?;
    // O_NONBLOCK only guarded the open; reads of a (possibly dataless, cloud-backed) regular
    // file block normally.
    let flags = fcntl_getfl(&file)?;
    fcntl_setfl(&file, flags.difference(OFlags::NONBLOCK))?;
    Ok(file)
}

/// [`open_regular`] that also returns the handle's `fstat`.
fn open_regular_meta(path: &Path) -> io::Result<(File, fs::Metadata)> {
    let file = open_regular(path)?;
    let meta = file.metadata()?;
    Ok((file, meta))
}

/// Open a file the user picked (an attachment to add, an icon or QR image) for reading, once
/// (security scan 2026-12-05 findings 18, 26, 73, 74): `O_RDONLY | O_NOFOLLOW | O_NONBLOCK |
/// O_CLOEXEC` (std always sets `O_CLOEXEC`), then `fstat` on the handle. Only a regular file
/// is accepted; a symlink as the final component, a directory, FIFO, device or socket is
/// [`SyncError::NotARegularFile`], returned at once (the non-blocking open never waits for a
/// FIFO writer). Reads through the returned handle block normally. The length comes from the
/// handle's `fstat`, so the caller size-checks and reads the same file, whatever happens to
/// the path afterwards. A missing file or any other failure is [`SyncError::Io`]. Directory
/// components of `path` are followed (the picker chose them).
pub fn open_user_file(path: &Path) -> Result<(File, u64), SyncError> {
    let (file, meta) = open_regular_meta(path).map_err(|e| user_file_error(path, e))?;
    Ok((file, meta.len()))
}

/// [`open_user_file`] and read the whole file, for small inputs read at once (icon images, QR
/// images). A file over `cap` bytes by its `fstat` is [`SyncError::FileTooLarge`] before
/// anything is read; one that grows past that length while being read is refused as
/// [`SyncError::Io`] (`InvalidData`, it changed while being read). The bytes are wiped on
/// drop (a QR image carries a TOTP secret).
pub fn read_user_file_capped(path: &Path, cap: u64) -> Result<Zeroizing<Vec<u8>>, SyncError> {
    use std::io::Read;
    let (mut file, len) = open_user_file(path)?;
    if len > cap {
        return Err(SyncError::FileTooLarge {
            path: path.to_owned(),
            len,
            cap,
        });
    }
    let size = usize::try_from(len).map_err(|_| SyncError::FileTooLarge {
        path: path.to_owned(),
        len,
        cap,
    })?;
    // One allocation, never grown (a reallocation would leave an unwiped copy behind); the
    // extra byte detects a file that grew since the fstat.
    let mut buf = Zeroizing::new(vec![0u8; size.saturating_add(1)]);
    let mut filled = 0;
    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(SyncError::io(path, e)),
        }
    }
    if filled > size {
        return Err(SyncError::io(
            path,
            io::Error::new(ErrorKind::InvalidData, "the file changed while being read"),
        ));
    }
    buf.truncate(filled);
    Ok(buf)
}

/// An error opening a user-picked file: a symlink or anything not a regular file (including
/// a socket, which `open` refuses with `EOPNOTSUPP`, and a device without a driver, `ENXIO`)
/// is [`SyncError::NotARegularFile`].
fn user_file_error(path: &Path, e: io::Error) -> SyncError {
    use rustix::io::Errno;
    let special = [Errno::NXIO, Errno::OPNOTSUPP, Errno::NOTSUP]
        .iter()
        .any(|errno| e.raw_os_error() == Some(errno.raw_os_error()));
    if is_unsafe_entry(&e) || special {
        SyncError::NotARegularFile(path.to_owned())
    } else {
        SyncError::io(path, e)
    }
}

/// The plaintext format version of a package's `vault.bin` as it is on disk right now (see
/// [`SyncedVault::disk_format`](crate::SyncedVault::disk_format)).
///
/// This is an UNAUTHENTICATED plaintext label: anyone who can write the file can set it.
/// Use it for UI hints only, never for a security decision that the unlock does not repeat.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskFormat {
    /// A regular file starting with [`vault_core::MAGIC`]; the big-endian u16 after it, as
    /// read (0 and versions above [`vault_core::FORMAT_VERSION`] included).
    Version(u16),
    /// A regular file shorter than 6 bytes or not starting with the magic.
    NotAVault,
    /// Missing, a symlink or other non-regular entry, a cloud placeholder (not downloaded),
    /// or an I/O or permission error.
    Unavailable,
}

/// Read the 6-byte magic + version prefix of `file` (see [`DiskFormat`]). Never follows a
/// final symlink, never blocks on a FIFO, never asks `hooks` for a download: an entry
/// `hooks.is_evicted` reports is `Unavailable` without being opened.
pub(crate) fn disk_format(file: &Path, hooks: &dyn crate::CloudHooks) -> DiskFormat {
    use std::io::Read;
    // Asked before the open so a placeholder is never even opened (a read would materialise
    // it). A symlink or FIFO is still refused by `open_regular` below.
    if hooks.is_evicted(file) {
        return DiskFormat::Unavailable;
    }
    let Ok(f) = open_regular(file) else {
        return DiskFormat::Unavailable;
    };
    let mut head = Vec::with_capacity(6);
    if f.take(6).read_to_end(&mut head).is_err() {
        return DiskFormat::Unavailable;
    }
    match head.as_slice() {
        [m0, m1, m2, m3, v0, v1] if [*m0, *m1, *m2, *m3] == vault_core::MAGIC => {
            DiskFormat::Version(u16::from_be_bytes([*v0, *v1]))
        }
        _ => DiskFormat::NotAVault,
    }
}

/// Whether `e` (from [`open_regular`], [`check_regular`] or an `O_NOFOLLOW` open) means the
/// entry is a symlink or not a regular file.
pub(crate) fn is_unsafe_entry(e: &io::Error) -> bool {
    e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
        || e.get_ref()
            .is_some_and(|inner| inner.is::<NotRegularFile>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let p = Path::new("/x/My.vault");
        assert_eq!(vault_file(p), Path::new("/x/My.vault/vault.bin"));
        assert_eq!(attachments_dir(p), Path::new("/x/My.vault/attachments"));
        assert_eq!(vault_name(p), "My");
        assert_eq!(vault_name(Path::new("/x/plain")), "plain");
        assert_eq!(vault_name(Path::new("/x/.vault")), ".vault");
    }

    #[test]
    fn names_compare_after_nfc() {
        let composed = "\u{c4}rzte.vault"; // Ä as one code point
        let decomposed = "A\u{308}rzte.vault"; // A + combining diaeresis
        assert_ne!(composed, decomposed);
        assert_eq!(nfc(decomposed), composed);
        assert!(matches!(nfc(composed), Cow::Borrowed(_)));
        assert_eq!(fold_name(decomposed), fold_name("\u{e4}RZTE.VAULT"));
        assert_ne!(fold_name(decomposed), fold_name("Arzte.vault"));
        assert!(same_component(OsStr::new(composed), OsStr::new(decomposed)));
        assert!(!same_component(
            OsStr::new(composed),
            OsStr::new("\u{e4}rzte.vault")
        ));

        let path = PathBuf::from(format!("/d/{decomposed}/vault.bin"));
        let pkg = PathBuf::from(format!("/d/{composed}"));
        assert_eq!(strip_prefix_nfc(&path, &pkg), Some(Path::new("vault.bin")));
        assert_eq!(strip_prefix_nfc(&pkg, &pkg), Some(Path::new("")));
        assert_eq!(strip_prefix_nfc(&path, Path::new("/d/Arzte.vault")), None);
        assert_eq!(strip_prefix_nfc(Path::new("/d"), &pkg), None);
        assert_eq!(
            path_key(&path),
            PathBuf::from(format!("/d/{composed}/vault.bin"))
        );
    }

    #[test]
    fn ensure_dir_refuses_symlinks_and_files() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        ensure_dir(&real).unwrap();
        ensure_dir(&real).unwrap();
        assert!(check_dir(&real).unwrap());
        assert!(!check_dir(&dir.path().join("none")).unwrap());

        let outside = tempfile::tempdir().unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(outside.path(), &link).unwrap();
        assert!(matches!(
            ensure_dir(&link),
            Err(SyncError::UnsafePackageDir(_))
        ));
        assert!(matches!(
            check_dir(&link),
            Err(SyncError::UnsafePackageDir(_))
        ));

        let file = dir.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert!(matches!(
            ensure_dir(&file),
            Err(SyncError::UnsafePackageDir(_))
        ));
    }
}
