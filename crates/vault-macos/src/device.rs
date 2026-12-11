//! Per-machine device identity (spec 04 §1). Not secret.

use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::OnceLock;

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
/// Calls [`try_device_id`]. On error it logs a warning and returns a random id
/// generated once per process (not persisted).
pub fn device_id() -> Uuid {
    match try_device_id() {
        Ok(id) => id,
        Err(e) => {
            let id = process_temp_id();
            tracing::warn!(error = %e, fallback = %id, "using unpersisted device id");
            id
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
    let path = dir.join(FILE_NAME);
    match read_stored(&path) {
        Stored::Id(id) => Ok(id),
        Stored::Bad(reason) => Ok(temp_for(&reason)),
        Stored::Missing => create(dir, &path),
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

/// Opens without following a symlink and without blocking (a FIFO with no
/// writer opens at once), accepts only a regular file per `fstat` on the open
/// handle (so the path cannot be swapped between check and read), and reads at
/// most [`MAX_FILE_BYTES`] + 1 bytes.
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
/// with `link(2)`, which fails with `EEXIST` if anything appeared at `path`
/// meanwhile (a concurrent first run of the app or CLI, or a planted entry)
/// and never follows or replaces it. On `EEXIST` the entry is read again: a
/// valid id there wins, anything else gives the per-process id.
fn create(dir: &Path, path: &Path) -> io::Result<Uuid> {
    let id = Uuid::new_v4();
    fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        "{FILE_NAME}.tmp-{}-{}",
        std::process::id(),
        Uuid::new_v4().simple()
    ));
    let result = write_new(&tmp, id).and_then(|()| fs::hard_link(&tmp, path));
    let _ = fs::remove_file(&tmp);
    match result {
        Ok(()) => Ok(id),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => match read_stored(path) {
            Stored::Id(id) => Ok(id),
            Stored::Bad(reason) => Ok(temp_for(&reason)),
            Stored::Missing => Ok(temp_for("entry vanished while publishing")),
        },
        Err(e) => Err(e),
    }
}

fn write_new(tmp: &Path, id: Uuid) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts.open(tmp)?;
    // The umask can only clear bits, but set explicitly so the result never
    // depends on it.
    #[cfg(unix)]
    f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    writeln!(f, "{id}")?;
    f.sync_all()
}
