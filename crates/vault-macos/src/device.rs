//! Per-machine device identity (spec 04 §1). Not secret.

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::OnceLock;
use std::time::{Duration, SystemTime};

use uuid::Uuid;

use crate::MacError;

/// Application bundle identifier; also the Application Support subdirectory name.
pub const BUNDLE_ID: &str = "dev.vault.app";

/// Environment variable that overrides the stored device id (same as `vault-cli`).
pub const DEVICE_ID_ENV: &str = "VAULT_DEVICE_ID";

const FILE_NAME: &str = "device_id";

/// Largest `device_id` file accepted. The writer emits a 36-character UUID
/// and a newline; the slack allows surrounding whitespace or another UUID
/// spelling (braced, URN).
const MAX_FILE_BYTES: u64 = 64;

/// Returns this machine's device id; never fails.
///
/// Resolved once per process like [`try_device_id`] and cached (later calls
/// neither read the environment nor the file again). On error, or when the
/// stored entry is unusable, it logs a warning and returns a random id
/// generated once per process (not persisted); see [`device_id_is_temporary`].
pub fn device_id() -> Uuid {
    resolved().id
}

/// True exactly when [`device_id`] gives the per-process temporary id: the
/// stored `device_id` entry is unusable (left alone, spec 04 §1), it could not
/// be created, `VAULT_DEVICE_ID` is set but not a UUID, or there is no
/// Application Support folder. False when the id comes from the file (read or
/// just created) or from a valid `VAULT_DEVICE_ID`.
///
/// Uses the same cached outcome as [`device_id`] (resolving it first if
/// `device_id` was not called yet), so it never re-reads the file.
pub fn device_id_is_temporary() -> bool {
    resolved().temporary
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Resolved {
    id: Uuid,
    temporary: bool,
}

fn resolved() -> Resolved {
    static RESOLVED: OnceLock<Resolved> = OnceLock::new();
    *RESOLVED.get_or_init(|| resolve(std::env::var(DEVICE_ID_ENV).ok(), dirs::data_dir()))
}

/// [`device_id`]'s outcome from the environment value and the data folder
/// (separate from the cache so tests can drive each case).
fn resolve(env: Option<String>, data_dir: Option<std::path::PathBuf>) -> Resolved {
    let outcome = match env {
        Some(v) => v
            .trim()
            .parse()
            .map(|id| (id, false))
            .map_err(|e| MacError::Other(format!("{DEVICE_ID_ENV} is not a UUID: {e}"))),
        None => match data_dir {
            None => Err(MacError::Other("no Application Support directory".into())),
            Some(d) => {
                let dir = d.join(BUNDLE_ID);
                lookup(&dir).map_err(|e| MacError::Other(format!("{}: {e}", dir.display())))
            }
        },
    };
    match outcome {
        Ok((id, temporary)) => Resolved { id, temporary },
        Err(e) => {
            let id = process_temp_id();
            tracing::warn!(error = %e, fallback = %id, "using unpersisted device id");
            Resolved {
                id,
                temporary: true,
            }
        }
    }
}

/// Returns this machine's device id.
///
/// `VAULT_DEVICE_ID` wins if set (an unparsable value is an error). Otherwise
/// reads `<data_dir>/dev.vault.app/device_id`, creating it on first use.
pub fn try_device_id() -> Result<Uuid, MacError> {
    if let Ok(v) = std::env::var(DEVICE_ID_ENV) {
        return v
            .trim()
            .parse()
            .map_err(|e| MacError::Other(format!("{DEVICE_ID_ENV} is not a UUID: {e}")));
    }
    let dir = dirs::data_dir()
        .ok_or_else(|| MacError::Other("no Application Support directory".into()))?
        .join(BUNDLE_ID);
    device_id_in(&dir).map_err(|e| MacError::Other(format!("{}: {e}", dir.display())))
}

/// The random id used for this whole process when no stored id can be used.
fn process_temp_id() -> Uuid {
    static TEMP: OnceLock<Uuid> = OnceLock::new();
    *TEMP.get_or_init(Uuid::new_v4)
}

/// Reads `dir/device_id`.
///
/// - A regular file of at most 64 bytes holding a UUID: that id.
/// - No entry at the path: creates `dir` and a fresh UUIDv4 file (mode 0600)
///   and returns its id.
/// - Anything else (symlink, FIFO, directory, device, socket, oversized file,
///   unparsable content, read error): logs a warning and returns a random id
///   kept for this process only. The entry is left untouched (security review
///   2026-12-11, owner decision): no write, rename or delete.
///
/// Errors only when the missing file cannot be created.
pub fn device_id_in(dir: &Path) -> io::Result<Uuid> {
    lookup(dir).map(|(id, _)| id)
}

/// [`device_id_in`] plus whether the id is the per-process temporary one.
fn lookup(dir: &Path) -> io::Result<(Uuid, bool)> {
    let path = dir.join(FILE_NAME);
    match read_stored(&path) {
        Stored::Id(id) => Ok((id, false)),
        Stored::Bad(reason) => Ok((temp_for(&reason), true)),
        Stored::Missing => create(dir, &path, |from, to| fs::hard_link(from, to)),
    }
}

enum Stored {
    Id(Uuid),
    Missing,
    Bad(String),
}

fn temp_for(reason: &str) -> Uuid {
    let id = process_temp_id();
    tracing::warn!(reason, file = FILE_NAME, fallback = %id, "using unpersisted device id");
    id
}

/// On macOS, opens without following a symlink and without blocking
/// (`O_NOFOLLOW | O_NONBLOCK`: a FIFO with no writer opens at once). On every
/// host it accepts only a regular file per `fstat` on the open handle (so the
/// path cannot be swapped between check and read) and reads at most
/// [`MAX_FILE_BYTES`] + 1 bytes.
///
/// The two open flags are macOS-only because `libc` is a macOS-only
/// dependency of this crate. The non-macOS build (a compile stub for
/// dependents, not a shipped target) opens with plain read access: it follows
/// a symlink to a regular file and uses that file's id, and a FIFO there makes
/// the open block until a writer appears.
fn read_stored(path: &Path) -> Stored {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(target_os = "macos")]
    std::os::unix::fs::OpenOptionsExt::custom_flags(&mut opts, libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Stored::Missing,
        #[cfg(target_os = "macos")]
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Stored::Bad("symbolic link".into());
        }
        Err(e) => return Stored::Bad(format!("cannot open: {e}")),
    };
    let meta = match file.metadata() {
        Ok(m) => m,
        Err(e) => return Stored::Bad(format!("cannot stat: {e}")),
    };
    if !meta.is_file() {
        return Stored::Bad("not a regular file".into());
    }
    let too_big = || Stored::Bad(format!("larger than {MAX_FILE_BYTES} bytes"));
    if meta.len() > MAX_FILE_BYTES {
        return too_big();
    }
    let mut bytes = Vec::with_capacity(MAX_FILE_BYTES as usize + 1);
    if let Err(e) = file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes) {
        return Stored::Bad(format!("cannot read: {e}"));
    }
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return too_big();
    }
    match std::str::from_utf8(&bytes)
        .ok()
        .and_then(|s| s.trim().parse().ok())
    {
        Some(id) => Stored::Id(id),
        None => Stored::Bad("not a UUID".into()),
    }
}

/// Writes a fresh id to a unique temp file (create_new, 0600) and publishes it
/// with [`publish`], which never follows or replaces an entry that appeared at
/// `path` meanwhile (a concurrent first run of the app or CLI, or a planted
/// entry) and fails with `EEXIST` instead. On `EEXIST` the entry is read
/// again: a valid id there wins, anything else gives the per-process id.
///
/// Before that, removes temps of ours left by a killed run (see
/// [`remove_stale_temps`]). The temp is removed on every path.
fn create(
    dir: &Path,
    path: &Path,
    link: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<(Uuid, bool)> {
    let id = Uuid::new_v4();
    fs::create_dir_all(dir)?;
    remove_stale_temps(dir, SystemTime::now());
    let tmp = dir.join(format!(
        "{TEMP_PREFIX}{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    write_new(&tmp, id)?;
    let result = publish(&tmp, path, link);
    // After a successful rename the temp name is gone; on every other outcome
    // (linked, or either route failed) it is still ours to remove.
    if !matches!(result, Ok(Route::Renamed)) {
        let _ = fs::remove_file(&tmp);
    }
    match result {
        Ok(_) => Ok((id, false)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(match read_stored(path) {
            Stored::Id(id) => (id, false),
            Stored::Bad(reason) => (temp_for(&reason), true),
            Stored::Missing => (temp_for("entry vanished while publishing"), true),
        }),
        Err(e) => Err(e),
    }
}

/// Name prefix of the temps [`create`] writes.
const TEMP_PREFIX: &str = "device_id.tmp-";

/// Age past which a leftover temp is taken as abandoned by a killed run (a
/// live run removes its own temp within milliseconds).
const STALE_TEMP_AGE: Duration = Duration::from_secs(10 * 60);

/// Removes `dir/device_id.tmp-*` entries that are regular files per `lstat`
/// and were last modified more than [`STALE_TEMP_AGE`] before `now`. Nothing
/// is followed: a symlink, folder or other entry with such a name is left
/// alone, as is a fresh temp (a concurrent run's). Best effort, errors ignored.
fn remove_stale_temps(dir: &Path, now: SystemTime) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .as_encoded_bytes()
            .starts_with(TEMP_PREFIX.as_bytes())
        {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let stale = meta.file_type().is_file()
            && meta
                .modified()
                .ok()
                .and_then(|m| now.duration_since(m).ok())
                .is_some_and(|age| age > STALE_TEMP_AGE);
        if stale {
            let _ = fs::remove_file(&path);
        }
    }
}

/// How [`publish`] put the temp in place.
#[derive(Debug, PartialEq, Eq)]
enum Route {
    /// `link(2)`: the temp is still there under its own name.
    Linked,
    /// No-replace rename: the temp name is gone.
    Renamed,
}

/// Publishes `tmp` at `path` without ever replacing an entry there.
///
/// First `link` (`link(2)` in production). If that fails because the volume
/// has no hard links (some network homes, FAT/exFAT; see
/// [`links_unsupported`]), a no-replace rename (`renamex_np` with
/// `RENAME_EXCL`) instead. Never a plain, replacing rename. `EEXIST` from
/// either route comes back as `AlreadyExists`; a volume supporting neither
/// gives the rename's error.
fn publish(
    tmp: &Path,
    path: &Path,
    link: impl FnOnce(&Path, &Path) -> io::Result<()>,
) -> io::Result<Route> {
    match link(tmp, path) {
        Ok(()) => Ok(Route::Linked),
        Err(link_err) if links_unsupported(&link_err) => match rename_noreplace(tmp, path) {
            Ok(()) => Ok(Route::Renamed),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(e),
            Err(e) => Err(io::Error::new(
                e.kind(),
                format!("hard link: {link_err}; no-replace rename: {e}"),
            )),
        },
        Err(e) => Err(e),
    }
}

/// `link(2)` errors meaning "this volume does not do hard links": `EPERM`
/// (POSIX's code for a filesystem without links; also a policy refusal, for
/// which the rename is equally safe), `ENOTSUP` and `EOPNOTSUPP` (distinct on
/// macOS), `ENOSYS`. Not `EMLINK` (link count limit) nor `EXDEV`. Off macOS
/// always false: there is no no-replace rename to fall back to.
fn links_unsupported(e: &io::Error) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(
            e.raw_os_error(),
            Some(libc::EPERM | libc::ENOTSUP | libc::EOPNOTSUPP | libc::ENOSYS)
        )
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = e;
        false
    }
}

/// Renames `from` to `to` only if nothing exists at `to` (not even a dangling
/// symlink); `EEXIST` otherwise. The volume may refuse `RENAME_EXCL`
/// (`ENOTSUP`), which is returned as is.
#[cfg(target_os = "macos")]
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let from = CString::new(from.as_os_str().as_bytes())?;
    let to = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both pointers come from CStrings alive across the call, so they
    // are valid and NUL-terminated; renamex_np only reads them, and
    // RENAME_EXCL is a flag documented for it in rename(2).
    let rc = unsafe { libc::renamex_np(from.as_ptr(), to.as_ptr(), libc::RENAME_EXCL) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "macos"))]
fn rename_noreplace(_from: &Path, _to: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no-replace rename is only implemented on macOS",
    ))
}

/// Creates `tmp` (create_new, 0600) holding `id`; on a failure after the
/// file was created, removes it again.
fn write_new(tmp: &Path, id: Uuid) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(tmp)?;
    let result = (|| {
        // The umask can only clear bits, but set explicitly so the result
        // never depends on it.
        #[cfg(unix)]
        f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        writeln!(f, "{id}")?;
        f.sync_all()
    })();
    if result.is_err() {
        drop(f);
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn unsupported_link(_: &Path, _: &Path) -> io::Result<()> {
        #[cfg(target_os = "macos")]
        return Err(io::Error::from_raw_os_error(libc::ENOTSUP));
        #[cfg(not(target_os = "macos"))]
        Err(io::Error::other("unused"))
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn link_errors_that_mean_unsupported() {
        for code in [libc::EPERM, libc::ENOTSUP, libc::EOPNOTSUPP, libc::ENOSYS] {
            assert!(
                links_unsupported(&io::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
        for code in [
            libc::EMLINK,
            libc::EXDEV,
            libc::EEXIST,
            libc::EACCES,
            libc::EIO,
        ] {
            assert!(
                !links_unsupported(&io::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn unsupported_links_take_the_rename_route() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("device_id");
        fs::write(&src, b"new").unwrap();
        assert_eq!(
            publish(&src, &dst, unsupported_link).unwrap(),
            Route::Renamed
        );
        assert_eq!(fs::read(&dst).unwrap(), b"new");
        assert!(!src.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn rename_route_never_replaces() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        fs::write(&src, b"new").unwrap();

        // A regular file, a dangling symlink, a folder: each stays as it was.
        let file = tmp.path().join("file");
        fs::write(&file, b"old").unwrap();
        let e = publish(&src, &file, unsupported_link).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&file).unwrap(), b"old");

        let link = tmp.path().join("link");
        std::os::unix::fs::symlink(tmp.path().join("missing"), &link).unwrap();
        let e = publish(&src, &link, unsupported_link).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert!(!tmp.path().join("missing").exists());

        let dir = tmp.path().join("dir");
        fs::create_dir(&dir).unwrap();
        let e = publish(&src, &dir, unsupported_link).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert!(dir.is_dir());

        assert_eq!(fs::read(&src).unwrap(), b"new", "temp untouched");
    }

    #[test]
    fn other_link_errors_do_not_rename() {
        let tmp = tempfile::tempdir().unwrap();
        let src = tmp.path().join("src");
        let dst = tmp.path().join("device_id");
        fs::write(&src, b"new").unwrap();
        let e = publish(&src, &dst, |_, _| Err(io::Error::other("boom"))).unwrap_err();
        assert_eq!(e.to_string(), "boom");
        assert!(!dst.exists());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn create_via_rename_route_leaves_only_the_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(FILE_NAME);
        let (id, temporary) = create(tmp.path(), &path, unsupported_link).unwrap();
        assert!(!temporary);
        assert_eq!(fs::read_to_string(&path).unwrap(), format!("{id}\n"));
        assert_eq!(names(tmp.path()), [FILE_NAME]);
        assert_eq!(lookup(tmp.path()).unwrap(), (id, false));
    }

    #[test]
    fn failed_publish_removes_the_temp() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join(FILE_NAME);
        create(tmp.path(), &path, |_, _| Err(io::Error::other("boom"))).unwrap_err();
        assert!(names(tmp.path()).is_empty());
    }

    /// Two racers per round, both through the same route; one id wins and both
    /// return it.
    fn race(link_unsupported: bool) {
        for _ in 0..40 {
            let tmp = tempfile::tempdir().unwrap();
            let dir = Arc::new(tmp.path().join("dev.vault.app"));
            let barrier = Arc::new(Barrier::new(2));
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let (dir, barrier) = (Arc::clone(&dir), Arc::clone(&barrier));
                    std::thread::spawn(move || {
                        barrier.wait();
                        let path = dir.join(FILE_NAME);
                        if link_unsupported {
                            create(&dir, &path, unsupported_link).unwrap()
                        } else {
                            create(&dir, &path, |a, b| fs::hard_link(a, b)).unwrap()
                        }
                    })
                })
                .collect();
            let got: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
            assert_eq!(got[0], got[1]);
            assert!(!got[0].1);
            let stored = fs::read_to_string(dir.join(FILE_NAME)).unwrap();
            assert_eq!(stored, format!("{}\n", got[0].0));
            assert_eq!(names(&dir), [FILE_NAME]);
        }
    }

    #[test]
    fn concurrent_first_run_link_route() {
        race(false);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn concurrent_first_run_rename_route() {
        race(true);
    }

    #[test]
    fn resolve_outcomes() {
        let id = Uuid::new_v4();
        assert_eq!(
            resolve(Some(format!(" {id}\n")), None),
            Resolved {
                id,
                temporary: false
            }
        );
        let bad_env = resolve(Some("nope".into()), None);
        assert_eq!(
            bad_env,
            Resolved {
                id: process_temp_id(),
                temporary: true
            }
        );
        // No Application Support folder.
        assert!(resolve(None, None).temporary);

        // Created on first use, then read back: never temporary.
        let tmp = tempfile::tempdir().unwrap();
        let created = resolve(None, Some(tmp.path().to_owned()));
        assert!(!created.temporary);
        assert_eq!(resolve(None, Some(tmp.path().to_owned())), created);

        // A bad entry: the per-process id, temporary.
        let bad = tempfile::tempdir().unwrap();
        fs::create_dir(bad.path().join(BUNDLE_ID)).unwrap();
        fs::write(bad.path().join(BUNDLE_ID).join(FILE_NAME), b"garbage").unwrap();
        assert_eq!(
            resolve(None, Some(bad.path().to_owned())),
            Resolved {
                id: process_temp_id(),
                temporary: true
            }
        );

        // Cannot be created (the data folder is a regular file).
        let file = tempfile::NamedTempFile::new().unwrap();
        assert_eq!(
            resolve(None, Some(file.path().to_owned())),
            Resolved {
                id: process_temp_id(),
                temporary: true
            }
        );
    }
}
