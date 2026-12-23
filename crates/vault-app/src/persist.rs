//! Small JSON files in `~/Library/Application Support/<bundle id>/` (specs/05-ui.md §1, §2.1).
//!
//! Nothing here is secret: window geometry, vault paths and General settings only. Every failure is
//! non-fatal: a missing or corrupt file means "use defaults", a failed write is logged. An
//! unreadable settings.json is moved aside first and the app says so once
//! ([`load_settings_checked`]): it holds the per-vault rollback anchor and stale flags.
//!
//! Not secret, but private (security review 2026-11-26 L-09): vault paths, vault and slot ids
//! and the lock settings. The folder is kept 0700 and every file is written 0600 through
//! [`write_private`] (random-suffix temp created exclusively, removed on failure, renamed
//! over the target), the export's own writer; files left 0644 by older builds are narrowed
//! on the first write.

use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize, de::DeserializeOwned};

use vault_sync::SyncError;

use crate::state::{Settings, write_private};

const WINDOW_FILE: &str = "window.json";
const RECENT_FILE: &str = "recent.json";
const SETTINGS_FILE: &str = "settings.json";
/// "We own pasteboard change count N" for the launch clear (`clipboard::ClipboardMark`).
pub const CLIPBOARD_FILE: &str = "clipboard.json";
/// How many recent vaults the choose-vault screen lists.
pub const RECENT_MAX: usize = 8;

/// Persisted main-window geometry, in logical pixels.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct WindowState {
    pub x: f32,
    pub y: f32,
    pub width: f32,
    pub height: f32,
    /// Sidebar and item-list widths; `None` until the user drags a divider.
    #[serde(default)]
    pub columns: Option<[f32; 2]>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct RecentFile {
    vaults: Vec<PathBuf>,
}

/// `~/Library/Application Support/dev.vault.app`, if the platform has one.
pub fn support_dir() -> Option<PathBuf> {
    Some(dirs::data_dir()?.join(vault_macos::BUNDLE_ID))
}

/// Largest `window.json` / `recent.json` read: 64 KiB. The larger, `recent.json`, holds at
/// most [`RECENT_MAX`] (8) paths of at most 1024 bytes (`PATH_MAX`), each byte at most 6
/// once JSON-escaped (`\u00XX`): under 49 KiB with the pretty-printing, so a file this app
/// wrote never reaches it.
const MAX_SMALL_JSON_SIZE: u64 = 64 * 1024;

/// `path` parsed as `T`, or `None` (defaults) on any failure, silently as before: missing,
/// a symlink (never followed), a FIFO or other non-regular entry (refused without waiting
/// for a writer), larger than [`MAX_SMALL_JSON_SIZE`] (not read), or not parsable.
fn read_json<T: DeserializeOwned>(path: &Path) -> Option<T> {
    let bytes = vault_sync::read_user_file_capped(path, MAX_SMALL_JSON_SIZE).ok()?;
    match serde_json::from_slice(&bytes) {
        Ok(v) => Some(v),
        Err(e) => {
            eprintln!("vault: ignoring unreadable {}: {e}", path.display());
            None
        }
    }
}

/// Write 0600 via a random sibling temp file + rename so a crash never leaves half a JSON
/// file, into a 0700 folder.
pub(crate) fn write_json<T: Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        make_private_dir(dir)?;
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(io::Error::other)?;
    write_private(path, &bytes)
}

/// Creates `dir` if needed and narrows it to 0700 and our files in it to 0600 (the
/// migration for files older builds wrote 0644). Narrowing is best effort: a failure is
/// logged and the write goes ahead.
fn make_private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let narrow = |path: &Path, mode: u32| {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return;
        };
        // Never chmod through a link; only our folder, and our files only as files (a
        // folder planted under a file name is left alone).
        let ours = if path == dir {
            meta.is_dir()
        } else {
            meta.is_file()
        };
        if ours
            && meta.permissions().mode() & 0o777 != mode
            && let Err(e) = fs::set_permissions(path, Permissions::from_mode(mode))
        {
            eprintln!("vault: could not restrict {}: {e}", path.display());
        }
    };
    narrow(dir, 0o700);
    for name in [WINDOW_FILE, RECENT_FILE, SETTINGS_FILE, CLIPBOARD_FILE] {
        narrow(&dir.join(name), 0o600);
    }
    Ok(())
}

fn log_write(path: &Path, result: io::Result<()>) {
    if let Err(e) = result {
        eprintln!("vault: could not write {}: {e}", path.display());
    }
}

/// Whether the failed write of `window.json` / `recent.json` was already logged in this
/// process.
static WINDOW_WARNED: AtomicBool = AtomicBool::new(false);
static RECENT_WARNED: AtomicBool = AtomicBool::new(false);

/// Writes `value` to `dir/name` (security review 2026-12-11 I-41). A failure (the target is
/// a symlink or a directory, the rename fails) is logged once per process per file, as a
/// warning naming the file and the error kind only: the error's text could carry the path.
/// Returns whether this call logged.
fn save_small_json<T: Serialize>(dir: &Path, name: &str, value: &T, warned: &AtomicBool) -> bool {
    match write_json(&dir.join(name), value) {
        Ok(()) => false,
        Err(e) if !warned.swap(true, Ordering::Relaxed) => {
            log::warn!("could not save {name}: {:?}", e.kind());
            true
        }
        Err(_) => false,
    }
}

pub fn load_window_state() -> Option<WindowState> {
    let state: WindowState = read_json(&support_dir()?.join(WINDOW_FILE))?;
    let sane = [state.x, state.y, state.width, state.height]
        .iter()
        .all(|v| v.is_finite())
        && state.width > 0.
        && state.height > 0.;
    sane.then_some(state)
}

pub fn save_window_state(state: &WindowState) {
    if let Some(dir) = support_dir() {
        save_small_json(&dir, WINDOW_FILE, state, &WINDOW_WARNED);
    }
}

pub fn load_recent() -> Vec<PathBuf> {
    support_dir()
        .and_then(|dir| read_json::<RecentFile>(&dir.join(RECENT_FILE)))
        .map(|f| f.vaults)
        .unwrap_or_default()
}

pub fn save_recent(vaults: &[PathBuf]) {
    if let Some(dir) = support_dir() {
        let file = RecentFile {
            vaults: vaults.to_vec(),
        };
        save_small_json(&dir, RECENT_FILE, &file, &RECENT_WARNED);
    }
}

/// Settings from `dir/settings.json`; defaults if missing or unreadable, and any value
/// outside the General tab's choices snapped back to its default.
#[cfg(test)]
pub fn load_settings_from(dir: &Path) -> Settings {
    load_settings_checked(dir).0
}

/// An unreadable settings.json is moved aside under this prefix plus the unix seconds.
const CORRUPT_PREFIX: &str = "settings.json.corrupt-";
/// How many moved-aside files are kept, newest first.
const CORRUPT_KEEP: usize = 3;

/// Largest settings.json read: 1 MiB. A real one is a few KiB (about 0.5 KiB per vault per
/// store, the folder list at most 16 paths), so this leaves room for hundreds of vaults
/// while keeping the launch read and parse small (APP-1, after RUSTSEC-2026-0650).
pub const MAX_SETTINGS_FILE_SIZE: u64 = 1024 * 1024;

/// [`load_settings_from`], and whether a settings.json that exists could not be read as
/// settings (scan 2026-12-04 C): not JSON, not an object, a key of the wrong type, too
/// deeply nested, larger than [`MAX_SETTINGS_FILE_SIZE`], not a regular file, or a read
/// error. It is read without following a symlink (`vault_sync::read_user_file_capped`), and
/// an oversized file is judged by its `fstat`, never read. The defaults are returned. A
/// regular file is moved aside as
/// `settings.json.corrupt-<unix secs>`, 0600 (never overwritten by the defaults' next save;
/// the 3 newest kept). A directory or symlink is left in place: the saves refuse to write
/// over either (`write_private` refuses a symlink; a rename onto a directory fails), so
/// this session's settings are not saved, and each failed save is logged.
/// A malformed per-vault entry is not this: the lenient maps drop it alone.
pub fn load_settings_checked(dir: &Path) -> (Settings, bool) {
    let path = dir.join(SETTINGS_FILE);
    let error = match vault_sync::read_user_file_capped(&path, MAX_SETTINGS_FILE_SIZE) {
        Ok(bytes) => match parse_settings(&bytes) {
            Ok(settings) => return (settings.sanitized(), false),
            Err(e) => LoadError::Parse(e),
        },
        Err(SyncError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return (Settings::default(), false);
        }
        Err(SyncError::Io { source, .. }) => LoadError::Read(source.kind()),
        Err(SyncError::FileTooLarge { len, .. }) => LoadError::TooLarge(len),
        Err(SyncError::NotARegularFile(_)) => LoadError::NotRegular,
        Err(_) => LoadError::Read(io::ErrorKind::Other),
    };
    eprintln!("{}", reset_log_line(&error));
    if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file()) {
        set_aside(dir);
    } else {
        eprintln!("vault: settings.json is not a regular file: left in place, not saved over");
    }
    (Settings::default(), true)
}

/// Why settings.json was reset.
enum LoadError {
    Read(io::ErrorKind),
    /// Over [`MAX_SETTINGS_FILE_SIZE`] by its `fstat`; this many bytes.
    TooLarge(u64),
    /// A symlink, folder, FIFO or other non-regular entry.
    NotRegular,
    Parse(serde_json::Error),
}

/// The log line for a reset: the error's kind and position only. serde_json's message
/// can quote values from the file (vault ids, wrapped Touch ID material), so it is never
/// printed.
fn reset_log_line(error: &LoadError) -> String {
    match error {
        LoadError::Read(kind) => {
            format!("vault: settings.json read error ({kind:?}); defaults for this launch")
        }
        LoadError::TooLarge(len) => format!(
            "vault: settings.json is {len} bytes, over the {MAX_SETTINGS_FILE_SIZE}-byte \
             limit; not read, defaults for this launch"
        ),
        LoadError::NotRegular => {
            "vault: settings.json is not a regular file; not read, defaults for this launch"
                .to_owned()
        }
        LoadError::Parse(e) => format!(
            "vault: settings.json does not parse ({:?} error at line {}, column {}); \
             defaults for this launch",
            e.classify(),
            e.line(),
            e.column()
        ),
    }
}

/// Parses settings.json straight into [`Settings`], with no generic `Value` pass over the
/// document (APP-1): the top level must be a JSON object (a list, which serde's derive
/// would also take positionally, is refused); unknown keys are skipped and so dropped by
/// the next save, as before; the per-key leniency lives in `state/settings.rs`'s `lenient*`
/// deserializers. serde_json's nesting limit (128) bounds the depth everywhere, so a deeply
/// nested file is a parse error, not a stack overflow.
fn parse_settings(bytes: &[u8]) -> serde_json::Result<Settings> {
    struct ObjectOnly;
    impl<'de> serde::de::Visitor<'de> for ObjectOnly {
        type Value = Settings;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("a JSON object")
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Settings, A::Error> {
            Settings::deserialize(serde::de::value::MapAccessDeserializer::new(map))
        }
    }
    let mut de = serde_json::Deserializer::from_slice(bytes);
    let settings = serde::Deserializer::deserialize_map(&mut de, ObjectOnly)?;
    de.end()?;
    Ok(settings)
}

/// Renames `dir/settings.json` to a free `settings.json.corrupt-<secs>[-n]`, then removes
/// all but the [`CORRUPT_KEEP`] newest of those. Failures are logged.
fn set_aside(dir: &Path) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut to = dir.join(format!("{CORRUPT_PREFIX}{secs}"));
    for n in 1.. {
        if fs::symlink_metadata(&to).is_err() {
            break;
        }
        to = dir.join(format!("{CORRUPT_PREFIX}{secs}-{n}"));
    }
    if let Err(e) = fs::rename(dir.join(SETTINGS_FILE), &to) {
        eprintln!("vault: could not move settings.json aside: {e}");
        return;
    }
    // It may hold the policies and anchors; an older build may have left it 0644.
    if let Err(e) = fs::set_permissions(&to, Permissions::from_mode(0o600)) {
        eprintln!("vault: could not restrict {}: {e}", to.display());
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    // (secs, n) of each moved-aside file; a name that does not parse is not ours.
    let mut aside: Vec<((u64, u64), PathBuf)> = entries
        .filter_map(|e| {
            let e = e.ok()?;
            let name = e.file_name();
            let rest = name.to_str()?.strip_prefix(CORRUPT_PREFIX)?;
            let (s, n) = rest.split_once('-').unwrap_or((rest, "0"));
            Some(((s.parse().ok()?, n.parse().ok()?), e.path()))
        })
        .collect();
    aside.sort_by_key(|(key, _)| std::cmp::Reverse(*key));
    for (_, old) in aside.iter().skip(CORRUPT_KEEP) {
        if let Err(e) = fs::remove_file(old) {
            eprintln!("vault: could not remove {}: {e}", old.display());
        }
    }
}

pub fn save_settings_to(dir: &Path, settings: &Settings) {
    let path = dir.join(SETTINGS_FILE);
    log_write(&path, write_json(&path, settings));
}

/// Settings next to window.json, loaded once at launch, and whether an unreadable file
/// was reset ([`load_settings_checked`]).
pub fn load_settings() -> (Settings, bool) {
    support_dir()
        .map(|dir| load_settings_checked(&dir))
        .unwrap_or_default()
}

/// Moves `path` to the front of `list`, dropping duplicates and trimming to [`RECENT_MAX`].
pub fn push_recent(list: &mut Vec<PathBuf>, path: &Path) {
    list.retain(|p| p != path);
    list.insert(0, path.to_owned());
    list.truncate(RECENT_MAX);
}

/// Longest vault name shown (unlock card, sidebar, Recents, Touch ID reason), in characters.
pub const VAULT_NAME_MAX: usize = 60;

/// Longest package path shown (Recents' second line, Settings, the create form), in
/// characters. The views also cut it with an ellipsis to their width.
pub const PATH_SHOWN_MAX: usize = 300;

/// Display name of a vault: its file stem through `text::sanitize_line` (control, bidi and
/// invisible characters replaced) cut to [`VAULT_NAME_MAX`] (security review 2026-12-04
/// L-54: the package name comes from whoever made the package). Display only: files are
/// always opened by the real path.
pub fn vault_name(path: &Path) -> String {
    let raw = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    crate::text::sanitize_line(&raw, VAULT_NAME_MAX)
}

/// A package or folder path for display, cleaned as [`vault_name`] and cut to
/// [`PATH_SHOWN_MAX`]. Display only.
pub fn path_shown(path: &Path) -> String {
    crate::text::sanitize_line(&path.display().to_string(), PATH_SHOWN_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{LocalSession, LocalTag, StaleMark, Tagged};

    fn tag(b: u8) -> LocalTag {
        LocalTag([b; 32])
    }

    fn owner(b: u8, epoch: u64) -> LocalSession {
        LocalSession { tag: tag(b), epoch }
    }

    #[test]
    fn push_recent_dedups_and_caps() {
        let mut list = Vec::new();
        for i in 0..RECENT_MAX + 3 {
            push_recent(&mut list, Path::new(&format!("/v/{i}.vault")));
        }
        push_recent(&mut list, Path::new("/v/9.vault"));
        assert_eq!(list.len(), RECENT_MAX);
        assert_eq!(list[0], Path::new("/v/9.vault"));
        assert_eq!(list.iter().filter(|p| p.ends_with("9.vault")).count(), 1);
    }

    #[test]
    fn settings_round_trip_through_settings_json() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_settings_from(dir.path()), Settings::default());
        let settings = Settings {
            auto_lock_minutes: None,
            lock_on_sleep: false,
            clipboard_clear_secs: 90,
            backup_enabled: false,
            retention_multiplier: 4.0,
            touch_id: [(
                vault_core::Uuid::new_v4(),
                Tagged::new(
                    owner(1, 0),
                    crate::state::TouchIdPolicy {
                        slot_id: vault_core::Uuid::new_v4(),
                        enrolled_at: 1,
                        last_password_unlock_at: 2,
                        failed_touch_attempts: 3,
                        stale: true,
                        ..Default::default()
                    },
                ),
            )]
            .into(),
            appearance: crate::state::Appearance::Dark,
            text_size: crate::state::TextSize::Larger,
            onboarding_dismissed: true,
            sidebar_hidden: true,
            show_in_dock: false,
            kdf_seen: [(
                vault_core::Uuid::new_v4(),
                Tagged::new(
                    owner(2, 7),
                    crate::state::KdfSeen {
                        m_cost_kib: 65536,
                        t_cost: 3,
                        p_cost: 4,
                    },
                ),
            )]
            .into(),
            freshness_seen: [(
                vault_core::Uuid::new_v4(),
                Tagged::unclaimed(crate::state::FreshnessSeen {
                    max_item_modified_at: 1_700_000_000_123,
                    slots_modified_at: 1_700_000_000_000,
                    item_count: 3,
                }),
            )]
            .into(),
            stale_vaults: [(
                vault_core::Uuid::new_v4(),
                Tagged::new(owner(3, 1), StaleMark {}),
            )]
            .into(),
            password_changed: [(
                vault_core::Uuid::new_v4(),
                Tagged::new(owner(4, 2), crate::state::PasswordChangedMark {}),
            )]
            .into(),
            lock_notices: [(
                vault_core::Uuid::new_v4(),
                Tagged::new(
                    owner(5, 3),
                    crate::state::LockNoticeMark {
                        notice: crate::state::LockNotice::KeepThisMac,
                    },
                ),
            )]
            .into(),
            plain_temp_dirs: vec![PathBuf::from("/Users/a/Downloads"), PathBuf::from("/tmp")],
        };
        save_settings_to(dir.path(), &settings);
        assert_eq!(load_settings_from(dir.path()), settings);
        let json = fs::read_to_string(dir.path().join(SETTINGS_FILE)).unwrap();
        assert!(json.contains("\"backup_enabled\": false"), "{json}");
        assert!(json.contains("\"retention_multiplier\": 4.0"), "{json}");
        assert!(json.contains("\"sidebar_hidden\": true"), "{json}");

        // Older or hand-edited files: missing keys take defaults, garbage is ignored.
        fs::write(
            dir.path().join(SETTINGS_FILE),
            r#"{"lock_on_sleep": false}"#,
        )
        .unwrap();
        let partial = load_settings_from(dir.path());
        assert!(!partial.lock_on_sleep);
        // A bad appearance / text size falls back for that key only.
        fs::write(
            dir.path().join(SETTINGS_FILE),
            r#"{"lock_on_sleep": false, "appearance": "purple", "text_size": 5,
                "onboarding_dismissed": true}"#,
        )
        .unwrap();
        let lenient = load_settings_from(dir.path());
        assert!(!lenient.lock_on_sleep);
        assert!(lenient.onboarding_dismissed);
        assert_eq!(lenient.appearance, crate::state::Appearance::System);
        assert_eq!(lenient.text_size, crate::state::TextSize::Default);
        assert_eq!(partial.clipboard_clear_secs, 30);
        assert!(partial.backup_enabled);
        assert!(!partial.sidebar_hidden, "the sidebar defaults to expanded");
        assert_eq!(partial.retention_multiplier, 1.0);
        // A multiplier outside the offered segments snaps back to 1x.
        for m in ["3.0", "0.0", "-1", "100"] {
            let json = format!(r#"{{"retention_multiplier": {m}}}"#);
            fs::write(dir.path().join(SETTINGS_FILE), json).unwrap();
            assert_eq!(
                load_settings_from(dir.path()).retention_multiplier,
                1.0,
                "{m}"
            );
        }
        for (minutes, secs) in [(0, 0), (9999, 9999)] {
            let json =
                format!(r#"{{"auto_lock_minutes": {minutes}, "clipboard_clear_secs": {secs}}}"#);
            fs::write(dir.path().join(SETTINGS_FILE), json).unwrap();
            assert_eq!(
                load_settings_from(dir.path()),
                Settings::default(),
                "{minutes}/{secs}"
            );
        }
        // A malformed sidebar flag falls back alone; the other settings survive.
        fs::write(
            dir.path().join(SETTINGS_FILE),
            r#"{"lock_on_sleep": false, "sidebar_hidden": "yes", "onboarding_dismissed": true}"#,
        )
        .unwrap();
        let sidebar = load_settings_from(dir.path());
        assert!(!sidebar.sidebar_hidden);
        assert!(!sidebar.lock_on_sleep);
        assert!(sidebar.onboarding_dismissed);
        fs::write(dir.path().join(SETTINGS_FILE), "not json").unwrap();
        assert_eq!(load_settings_from(dir.path()), Settings::default());
    }

    /// Every file in `dir` with its bytes.
    fn files(dir: &Path) -> Vec<(String, Vec<u8>)> {
        let mut out: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                (
                    e.file_name().to_string_lossy().into_owned(),
                    fs::read(e.path()).unwrap(),
                )
            })
            .collect();
        out.sort();
        out
    }

    /// Scan 2026-12-04 C: an unparsable settings.json (truncated, garbage, empty, not an
    /// object, a key of the wrong type) is moved aside byte for byte, reported as reset,
    /// and the defaults' next save writes a new file beside it, never over it.
    #[test]
    fn unparsable_settings_are_preserved() {
        let id = vault_core::Uuid::new_v4();
        let truncated =
            format!(r#"{{"freshness_seen": {{"{id}": {{"max_item_modified_at": 5, "slots_mod"#);
        let bad: [&[u8]; 9] = [
            truncated.as_bytes(),
            b"not json",
            b"\xff\xfe\x00garbage",
            b"",
            b"[]",
            b"[false, 5]",
            b"\"settings\"",
            b"null",
            br#"{"lock_on_sleep": "yes"}"#,
        ];
        for bytes in bad {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(SETTINGS_FILE), bytes).unwrap();
            let (settings, reset) = load_settings_checked(dir.path());
            let shown = String::from_utf8_lossy(bytes);
            assert!(reset, "{shown}");
            assert_eq!(settings, Settings::default(), "{shown}");
            let after = files(dir.path());
            assert_eq!(after.len(), 1, "{shown}: {after:?}");
            assert!(after[0].0.starts_with(CORRUPT_PREFIX), "{after:?}");
            assert_eq!(after[0].1, bytes, "{shown}: kept as it was");
            save_settings_to(dir.path(), &settings);
            let after = files(dir.path());
            assert_eq!(after.len(), 2, "{shown}: {after:?}");
            assert!(after.iter().any(|(_, b)| b == bytes), "{shown}");
            // The new file reads back with no reset; the moved one is not read again.
            assert_eq!(
                load_settings_checked(dir.path()),
                (Settings::default(), false)
            );
        }
    }

    /// The moved-aside copy is 0600 even when the bad file was 0644 (it can hold the
    /// Touch ID policies and anchors).
    #[test]
    fn moved_aside_settings_are_private() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        fs::write(&path, "{").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        assert!(load_settings_checked(dir.path()).1);
        let (name, _) = files(dir.path()).remove(0);
        assert!(name.starts_with(CORRUPT_PREFIX));
        assert_eq!(mode(&dir.path().join(name)), 0o600);
    }

    /// The reset log line names the error kind and position, never a value from the file.
    #[test]
    fn reset_log_line_quotes_nothing_from_the_file() {
        const MARKER: &str = "SECRET-MARKER-c0ffee";
        for json in [
            format!(r#"{{"lock_on_sleep": "{MARKER}"}}"#),
            format!(r#"{{"auto_lock_minutes": "{MARKER}"}}"#),
            format!(r#"{{"{MARKER}": tru"#),
            format!(r#""{MARKER}""#),
            format!(r#"{{"touch_id": {{"x": 1}}, "appearance": {MARKER}}}"#),
        ] {
            let e = parse_settings(json.as_bytes()).unwrap_err();
            // Control: serde_json's own message would leak it in at least the first case.
            let line = reset_log_line(&LoadError::Parse(e));
            assert!(!line.contains(MARKER), "{line}");
            assert!(line.contains("error at line "), "{line}");
        }
        let e = parse_settings(br#"{"lock_on_sleep": "SECRET-MARKER-c0ffee"}"#).unwrap_err();
        assert!(
            e.to_string().contains(MARKER),
            "the control: serde quotes values"
        );
        let line = reset_log_line(&LoadError::Read(io::ErrorKind::PermissionDenied));
        assert!(line.contains("read error (PermissionDenied)"), "{line}");
    }

    /// A settings.json that is a directory, or a symlink to garbage, is a reset but is left
    /// in place, and a save does not write over it.
    #[test]
    fn non_regular_settings_are_left_in_place_and_not_saved_over() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        fs::create_dir(&path).unwrap();
        fs::write(path.join("inside"), "kept").unwrap();
        assert_eq!(
            load_settings_checked(dir.path()),
            (Settings::default(), true)
        );
        save_settings_to(dir.path(), &Settings::default());
        assert!(path.is_dir());
        assert_eq!(fs::read_to_string(path.join("inside")).unwrap(), "kept");
        assert_eq!(files_named(dir.path()), [SETTINGS_FILE]);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        let target = dir.path().join("target");
        fs::write(&target, "garbage").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert_eq!(
            load_settings_checked(dir.path()),
            (Settings::default(), true)
        );
        save_settings_to(dir.path(), &Settings::default());
        assert!(
            fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "garbage");
        assert_eq!(files_named(dir.path()), [SETTINGS_FILE, "target"]);
    }

    fn files_named(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A missing file and a file with one malformed per-vault entry are not a reset: the
    /// entry is dropped alone (today's lenient maps), nothing is moved.
    #[test]
    fn missing_or_partly_valid_settings_are_not_a_reset() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load_settings_checked(dir.path()),
            (Settings::default(), false)
        );
        assert!(files(dir.path()).is_empty(), "nothing created");
        let (good, bad) = (vault_core::Uuid::new_v4(), vault_core::Uuid::new_v4());
        let json = format!(
            r#"{{"lock_on_sleep": false, "stale_vaults": {{"{good}": {{}}, "{bad}": 7}},
                "freshness_seen": {{"{good}": {{"max_item_modified_at": 5,
                    "slots_modified_at": 7}}, "{bad}": {{"max_item_modified_at": -1}}}}}}"#
        );
        fs::write(dir.path().join(SETTINGS_FILE), &json).unwrap();
        let (s, reset) = load_settings_checked(dir.path());
        assert!(!reset);
        assert!(!s.lock_on_sleep);
        assert_eq!(s.stale_vaults.keys().collect::<Vec<_>>(), [&good]);
        assert_eq!(s.freshness_seen.keys().collect::<Vec<_>>(), [&good]);
        assert_eq!(
            files(dir.path()),
            [(SETTINGS_FILE.to_owned(), json.into_bytes())]
        );
    }

    /// APP-1 review: `window.json` / `recent.json` are read capped, never through a link and
    /// never waiting on a FIFO; every such file reads as absent, and nothing is moved.
    #[test]
    fn small_json_files_are_read_capped_and_unfollowed() {
        use std::time::Duration;
        let dir = tempfile::tempdir().unwrap();
        let window = WindowState {
            x: 1.,
            y: 2.,
            width: 3.,
            height: 4.,
            columns: Some([5., 6.]),
        };
        let real = dir.path().join("real.json");
        write_json(&real, &window).unwrap();
        assert_eq!(
            read_json::<WindowState>(&real),
            Some(window),
            "a normal file loads"
        );

        let fifo = crate::bounded_read::test_fifo::Fifo::new(
            dir.path(),
            WINDOW_FILE,
            Duration::from_secs(5),
        );
        assert_eq!(read_json::<WindowState>(&fifo.path), None);
        fifo.assert_prompt();

        let link = dir.path().join(RECENT_FILE);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(
            read_json::<WindowState>(&link).is_none(),
            "link not followed"
        );

        let big = dir.path().join("big.json");
        let mut json = serde_json::to_vec(&window).unwrap();
        json.resize(MAX_SMALL_JSON_SIZE as usize + 1, b' ');
        fs::write(&big, &json).unwrap();
        assert!(
            read_json::<WindowState>(&big).is_none(),
            "oversized ignored"
        );
        json.truncate(MAX_SMALL_JSON_SIZE as usize);
        fs::write(&big, &json).unwrap();
        assert_eq!(read_json::<WindowState>(&big), Some(window), "at the cap");

        // The longest legitimate recent.json stays under the cap.
        let worst = PathBuf::from(format!("/{}", "\u{1}".repeat(1023)));
        let recent = RecentFile {
            vaults: vec![worst; RECENT_MAX],
        };
        let longest = dir.path().join("longest.json");
        write_json(&longest, &recent).unwrap();
        assert!(fs::metadata(&longest).unwrap().len() < MAX_SMALL_JSON_SIZE);
        assert!(read_json::<RecentFile>(&longest).is_some());

        assert!(
            files_named(dir.path())
                .iter()
                .all(|n| !n.contains("corrupt"))
        );
    }

    /// APP-1: a settings.json over the 1 MiB cap is a reset, moved aside unread (a sparse
    /// file: nothing is allocated either way); one of exactly the cap still loads.
    #[test]
    fn oversized_settings_are_set_aside_unread() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        fs::File::create(&path)
            .unwrap()
            .set_len(2 * MAX_SETTINGS_FILE_SIZE)
            .unwrap();
        assert_eq!(
            load_settings_checked(dir.path()),
            (Settings::default(), true),
            "defaults, and the reset toast is pending"
        );
        let names = files_named(dir.path());
        assert_eq!(names.len(), 1, "{names:?}");
        assert!(names[0].starts_with(CORRUPT_PREFIX), "{names:?}");
        let moved = fs::symlink_metadata(dir.path().join(&names[0])).unwrap();
        assert_eq!(moved.len(), 2 * MAX_SETTINGS_FILE_SIZE);
        assert_eq!(mode(&dir.path().join(&names[0])), 0o600);

        let dir = tempfile::tempdir().unwrap();
        let mut json = br#"{"lock_on_sleep": false}"#.to_vec();
        json.resize(MAX_SETTINGS_FILE_SIZE as usize, b' ');
        fs::write(dir.path().join(SETTINGS_FILE), &json).unwrap();
        let (s, reset) = load_settings_checked(dir.path());
        assert!(!reset && !s.lock_on_sleep);
    }

    /// APP-1: a symlinked settings.json is never followed, even to a valid file: defaults
    /// and the reset toast, the link left in place, its target untouched.
    #[test]
    fn symlinked_settings_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("elsewhere.json");
        fs::write(&target, r#"{"lock_on_sleep": false}"#).unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert_eq!(
            load_settings_checked(dir.path()),
            (Settings::default(), true)
        );
        assert!(fs::symlink_metadata(&path).unwrap().is_symlink());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            r#"{"lock_on_sleep": false}"#
        );
        assert_eq!(files_named(dir.path()), ["elsewhere.json", SETTINGS_FILE]);
    }

    /// APP-1 (RUSTSEC-2026-0650 made a nested file a stack overflow at every launch): 10 000
    /// unclosed `[` anywhere in a file under the cap is a parse error, so the file is moved
    /// aside and defaults apply, on a test thread's smaller stack.
    #[test]
    fn deeply_nested_settings_are_set_aside_without_a_crash() {
        let deep = "[".repeat(10_000);
        let id = vault_core::Uuid::new_v4();
        for json in [
            deep.clone(),
            format!(r#"{{"future_key": {deep}"#),
            format!(r#"{{"lock_on_sleep": false, "touch_id": {deep}"#),
            format!(r#"{{"kdf_seen": {{"{id}": {deep}"#),
            format!(r#"{{"stale_vaults": {deep}"#),
            format!(r#"{{"plain_temp_dirs": ["/a", {deep}"#),
            format!(r#"{{"appearance": {deep}"#),
            format!(r#"{{"show_in_dock": {{"x": {deep}"#),
            format!("{deep}{}", "]".repeat(10_000)),
        ] {
            let dir = tempfile::tempdir().unwrap();
            fs::write(dir.path().join(SETTINGS_FILE), &json).unwrap();
            let shown = &json[..json.len().min(40)];
            assert_eq!(
                load_settings_checked(dir.path()),
                (Settings::default(), true),
                "{shown}"
            );
            let after = files(dir.path());
            assert_eq!(after.len(), 1, "{shown}");
            assert!(after[0].0.starts_with(CORRUPT_PREFIX), "{shown}");
            assert_eq!(after[0].1, json.as_bytes(), "{shown}");
        }
    }

    /// APP-1: load, save, load keeps every known field; unknown top-level keys are read
    /// past (nested ones included) and, as before, not written back by the save.
    #[test]
    fn settings_round_trip_drops_unknown_keys_as_before() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        let (a, b) = (vault_core::Uuid::new_v4(), vault_core::Uuid::new_v4());
        let slot = vault_core::Uuid::new_v4();
        let owner = format!(r#""tag": "{}", "epoch": 2"#, "5a".repeat(32));
        let json = format!(
            r#"{{"auto_lock_minutes": 15, "lock_on_sleep": false, "clipboard_clear_secs": 90,
                "backup_enabled": false, "retention_multiplier": 4.0,
                "touch_id": {{"{a}": {{{owner}, "slot_id": "{slot}", "enrolled_at": 1,
                    "last_password_unlock_at": 2, "failed_touch_attempts": 1, "stale": true}},
                    "{b}": "malformed"}},
                "appearance": "dark", "text_size": "larger", "onboarding_dismissed": true,
                "sidebar_hidden": true, "show_in_dock": false,
                "kdf_seen": {{"{a}": {{{owner}, "m_cost_kib": 65536, "t_cost": 3, "p_cost": 4}}}},
                "freshness_seen": {{"{a}": {{"max_item_modified_at": 5,
                    "slots_modified_at": 7, "item_count": 2, "future_inner": [1]}}}},
                "stale_vaults": {{"{a}": {{{owner}}}}},
                "password_changed": {{"{b}": {{}}}},
                "lock_notices": {{"{a}": {{{owner}, "notice": "copy_across"}},
                    "{b}": {{"notice": "a_later_kind"}}}},
                "plain_temp_dirs": ["/Users/a/Downloads"],
                "future_key": {{"nested": [[[{{"x": null}}]]], "n": 1.5}},
                "future_flag": true}}"#
        );
        fs::write(&path, &json).unwrap();
        let (first, reset) = load_settings_checked(dir.path());
        assert!(!reset);
        assert_eq!(first.auto_lock_minutes, Some(15));
        assert_eq!(first.clipboard_clear_secs, 90);
        assert_eq!(first.retention_multiplier, 4.0);
        assert_eq!(first.appearance, crate::state::Appearance::Dark);
        assert_eq!(first.text_size, crate::state::TextSize::Larger);
        assert!(first.onboarding_dismissed && first.sidebar_hidden && !first.show_in_dock);
        assert!(!first.lock_on_sleep && !first.backup_enabled);
        assert_eq!(
            first.touch_id.keys().collect::<Vec<_>>(),
            [&a],
            "malformed b dropped"
        );
        assert_eq!(first.touch_id[&a].slot_id, slot);
        assert_eq!(first.touch_id[&a].epoch, Some(2));
        assert_eq!(first.kdf_seen[&a].t_cost, 3);
        assert_eq!(first.freshness_seen[&a].item_count, 2);
        assert_eq!(first.stale_vaults[&a].tag, Some(tag(0x5a)));
        assert_eq!(first.password_changed.keys().collect::<Vec<_>>(), [&b]);
        assert_eq!(
            first.lock_notices.keys().collect::<Vec<_>>(),
            [&a],
            "a kind this build does not know is dropped alone"
        );
        assert_eq!(
            first.lock_notices[&a].notice,
            crate::state::LockNotice::CopyAcross
        );
        assert_eq!(first.plain_temp_dirs, [PathBuf::from("/Users/a/Downloads")]);
        save_settings_to(dir.path(), &first);
        let saved = fs::read_to_string(&path).unwrap();
        assert!(!saved.contains("future"), "{saved}");
        assert_eq!(load_settings_checked(dir.path()), (first, false));
    }

    /// The moved-aside files: a name already taken gets `-n`; only the 3 newest are kept;
    /// other files in the folder are never touched.
    #[test]
    fn moved_aside_settings_keep_the_three_newest() {
        let dir = tempfile::tempdir().unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for (name, body) in [
            (format!("{CORRUPT_PREFIX}100"), "oldest"),
            (format!("{CORRUPT_PREFIX}200"), "older"),
            (format!("{CORRUPT_PREFIX}notanumber"), "not ours"),
            ("window.json".to_owned(), "{}"),
        ] {
            fs::write(dir.path().join(name), body).unwrap();
        }
        for round in ["one", "two"] {
            fs::write(dir.path().join(SETTINGS_FILE), round).unwrap();
            assert!(load_settings_checked(dir.path()).1);
        }
        let names: Vec<String> = files(dir.path()).into_iter().map(|(n, _)| n).collect();
        let aside: Vec<&String> = names
            .iter()
            .filter(|n| n.starts_with(CORRUPT_PREFIX) && !n.ends_with("notanumber"))
            .collect();
        assert_eq!(aside.len(), CORRUPT_KEEP, "{names:?}");
        assert!(
            !names.contains(&format!("{CORRUPT_PREFIX}100")),
            "{names:?}"
        );
        assert!(names.contains(&format!("{CORRUPT_PREFIX}200")), "{names:?}");
        assert!(names.contains(&format!("{CORRUPT_PREFIX}notanumber")));
        assert!(names.contains(&"window.json".to_owned()));
        // Both rounds kept, even within one second.
        let kept: Vec<Vec<u8>> = files(dir.path()).into_iter().map(|(_, b)| b).collect();
        assert!(kept.contains(&b"one".to_vec()) && kept.contains(&b"two".to_vec()));
        assert!(aside.iter().all(|n| {
            let rest = n.strip_prefix(CORRUPT_PREFIX).unwrap();
            rest == "200" || rest.split('-').next().unwrap().parse::<u64>().unwrap() >= now
        }));
    }

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    /// I-41: a `recent.json` / `window.json` that is a symlink or a directory is not
    /// written through; the failure is logged once per file however often the save runs,
    /// and a good save logs nothing.
    #[test]
    fn a_blocked_small_file_warns_once() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere.json");
        std::fs::write(&elsewhere, b"{}").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join(RECENT_FILE)).unwrap();
        std::fs::create_dir(dir.path().join(WINDOW_FILE)).unwrap();
        let recent = RecentFile {
            vaults: vec![PathBuf::from("/x.vault")],
        };
        let window = WindowState {
            x: 0.,
            y: 0.,
            width: 1.,
            height: 1.,
            columns: None,
        };
        let (recent_warned, window_warned) = (AtomicBool::new(false), AtomicBool::new(false));
        let logged = |n: usize| {
            (0..n)
                .map(|_| {
                    usize::from(save_small_json(
                        dir.path(),
                        RECENT_FILE,
                        &recent,
                        &recent_warned,
                    )) + usize::from(save_small_json(
                        dir.path(),
                        WINDOW_FILE,
                        &window,
                        &window_warned,
                    ))
                })
                .sum::<usize>()
        };
        assert_eq!(logged(3), 2, "one warning per file");
        assert_eq!(
            std::fs::read(&elsewhere).unwrap(),
            b"{}",
            "link not followed"
        );
        assert!(dir.path().join(WINDOW_FILE).is_dir());

        let ok = tempfile::tempdir().unwrap();
        let fresh = AtomicBool::new(false);
        assert!(!save_small_json(ok.path(), RECENT_FILE, &recent, &fresh));
        assert!(!fresh.load(Ordering::Relaxed));
    }

    /// L-09: after a save the folder is 0700 and every file 0600, files an older build left
    /// 0644 included, and no temp file is left behind.
    #[test]
    fn saves_are_private_and_narrow_older_files() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("dev.vault.app");
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, Permissions::from_mode(0o755)).unwrap();
        for name in [SETTINGS_FILE, RECENT_FILE, WINDOW_FILE] {
            let path = dir.join(name);
            fs::write(&path, "{}").unwrap();
            fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        }
        save_settings_to(&dir, &Settings::default());
        assert_eq!(mode(&dir), 0o700);
        for name in [SETTINGS_FILE, RECENT_FILE, WINDOW_FILE] {
            assert_eq!(mode(&dir.join(name)), 0o600, "{name}");
        }
        assert_eq!(load_settings_from(&dir), Settings::default());

        // A fresh folder: created 0700, each file written 0600.
        let fresh = root.path().join("new").join("dev.vault.app");
        let window = WindowState {
            x: 1.,
            y: 2.,
            width: 3.,
            height: 4.,
            columns: None,
        };
        write_json(&fresh.join(WINDOW_FILE), &window).unwrap();
        write_json(&fresh.join(RECENT_FILE), &RecentFile::default()).unwrap();
        save_settings_to(&fresh, &Settings::default());
        assert_eq!(mode(&fresh), 0o700);
        for name in [SETTINGS_FILE, RECENT_FILE, WINDOW_FILE] {
            assert_eq!(mode(&fresh.join(name)), 0o600, "{name}");
        }
        assert_eq!(
            read_json::<WindowState>(&fresh.join(WINDOW_FILE)),
            Some(window)
        );
        let leftovers: Vec<_> = fs::read_dir(&fresh)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    /// A failed write (here: a symlink planted at the target) leaves no temp file and
    /// writes nothing through the link.
    #[test]
    fn a_failed_save_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere.json");
        fs::write(&elsewhere, "untouched").unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.path().join(SETTINGS_FILE)).unwrap();
        assert!(write_json(&dir.path().join(SETTINGS_FILE), &Settings::default()).is_err());
        assert_eq!(fs::read_to_string(&elsewhere).unwrap(), "untouched");
        let tmp = fs::read_dir(dir.path())
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".tmp")
            })
            .count();
        assert_eq!(tmp, 0);
    }

    /// `show_in_dock` (05 §2.5): missing = true, `false` = false, garbage = true alone.
    #[test]
    fn show_in_dock_settings_json() {
        let dir = tempfile::tempdir().unwrap();
        let load = |json: &str| {
            fs::write(dir.path().join(SETTINGS_FILE), json).unwrap();
            load_settings_from(dir.path())
        };
        assert!(load(r#"{"lock_on_sleep": false}"#).show_in_dock);
        assert!(!load(r#"{"show_in_dock": false}"#).show_in_dock);
        let garbage =
            load(r#"{"show_in_dock": "no", "lock_on_sleep": false, "text_size": "large"}"#);
        assert!(garbage.show_in_dock);
        assert!(!garbage.lock_on_sleep);
        assert_eq!(garbage.text_size, crate::state::TextSize::Large);
        assert!(Settings::default().show_in_dock);
    }

    /// `kdf_seen` (L-01): a malformed entry or key is dropped alone; a non-map value is an
    /// empty map; the other settings survive either way.
    #[test]
    fn kdf_seen_settings_json_is_lenient() {
        let dir = tempfile::tempdir().unwrap();
        let load = |json: &str| {
            fs::write(dir.path().join(SETTINGS_FILE), json).unwrap();
            load_settings_from(dir.path())
        };
        let good = vault_core::Uuid::new_v4();
        let bad = vault_core::Uuid::new_v4();
        let json = format!(
            r#"{{"lock_on_sleep": false, "kdf_seen": {{
                "{good}": {{"m_cost_kib": 65536, "t_cost": 3, "p_cost": 4}},
                "{bad}": {{"m_cost_kib": -1, "t_cost": 3, "p_cost": 4}},
                "not-a-uuid": {{"m_cost_kib": 1, "t_cost": 1, "p_cost": 1}},
                "{bad}x": "junk"}}}}"#
        );
        let s = load(&json);
        assert!(!s.lock_on_sleep);
        assert_eq!(s.kdf_seen.len(), 1, "{:?}", s.kdf_seen);
        assert_eq!(
            s.kdf_seen[&good].value,
            crate::state::KdfSeen {
                m_cost_kib: 65536,
                t_cost: 3,
                p_cost: 4
            }
        );
        let s = load(r#"{"lock_on_sleep": false, "kdf_seen": [1, 2]}"#);
        assert!(!s.lock_on_sleep);
        assert!(s.kdf_seen.is_empty());
        assert!(load(r#"{}"#).kdf_seen.is_empty());
    }

    /// `freshness_seen` (I-02): lenient like `kdf_seen`; the other settings survive.
    #[test]
    fn freshness_seen_settings_json_is_lenient() {
        let dir = tempfile::tempdir().unwrap();
        let load = |json: &str| {
            fs::write(dir.path().join(SETTINGS_FILE), json).unwrap();
            load_settings_from(dir.path())
        };
        let (good, bad) = (vault_core::Uuid::new_v4(), vault_core::Uuid::new_v4());
        let s = load(&format!(
            r#"{{"lock_on_sleep": false, "freshness_seen": {{
                "{good}": {{"max_item_modified_at": 5, "slots_modified_at": 7}},
                "{bad}": {{"max_item_modified_at": -1, "slots_modified_at": 7}},
                "not-a-uuid": {{"max_item_modified_at": 1, "slots_modified_at": 1}}}}}}"#
        ));
        assert!(!s.lock_on_sleep);
        assert_eq!(s.freshness_seen.len(), 1, "{:?}", s.freshness_seen);
        assert_eq!(
            s.freshness_seen[&good].value,
            crate::state::FreshnessSeen {
                max_item_modified_at: 5,
                slots_modified_at: 7,
                item_count: 0,
            },
            "an entry from before item_count reads it as 0"
        );
        let s = load(r#"{"lock_on_sleep": false, "freshness_seen": "junk"}"#);
        assert!(!s.lock_on_sleep && s.freshness_seen.is_empty());
    }

    /// L-39: a settings.json from before the tags loads with every per-vault entry
    /// unclaimed; a tagged entry round-trips; a malformed tag drops that entry alone; the
    /// file stays 0600 and the tag is the only new key.
    #[test]
    fn local_state_tags_in_settings_json() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SETTINGS_FILE);
        let (a, b) = (vault_core::Uuid::new_v4(), vault_core::Uuid::new_v4());
        let slot = vault_core::Uuid::new_v4();
        // As the previous build wrote it.
        let old = format!(
            r#"{{"lock_on_sleep": false,
                "touch_id": {{"{a}": {{"slot_id": "{slot}", "enrolled_at": 1,
                    "last_password_unlock_at": 2, "failed_touch_attempts": 3, "stale": false}}}},
                "kdf_seen": {{"{a}": {{"m_cost_kib": 65536, "t_cost": 3, "p_cost": 4}}}},
                "freshness_seen": {{"{a}": {{"max_item_modified_at": 5, "slots_modified_at": 7,
                    "item_count": 2}}}},
                "stale_vaults": ["{a}"]}}"#
        );
        fs::write(&path, &old).unwrap();
        let s = load_settings_from(dir.path());
        assert!(!s.lock_on_sleep);
        assert_eq!(s.touch_id[&a].tag, None);
        assert_eq!(s.touch_id[&a].slot_id, slot);
        assert_eq!(s.touch_id[&a].failed_touch_attempts, 3);
        assert_eq!(s.kdf_seen[&a].tag, None);
        assert_eq!(s.kdf_seen[&a].t_cost, 3);
        assert_eq!(s.freshness_seen[&a].tag, None);
        assert_eq!(s.freshness_seen[&a].item_count, 2);
        assert_eq!(s.stale_vaults[&a].tag, None);

        // Tagged, written by this build: hex tag and key epoch beside the content.
        let mut s = s;
        s.kdf_seen.get_mut(&a).unwrap().tag = Some(tag(0xc3));
        s.kdf_seen.get_mut(&a).unwrap().epoch = Some(5);
        save_settings_to(dir.path(), &s);
        assert_eq!(mode(&path), 0o600);
        let json = fs::read_to_string(&path).unwrap();
        assert!(
            json.contains(&format!("\"tag\": \"{}\"", "c3".repeat(32))),
            "{json}"
        );
        assert!(json.contains("\"epoch\": 5"), "{json}");
        assert!(!json.contains("seen_at"), "{json}");
        assert_eq!(load_settings_from(dir.path()), s);

        // A malformed tag or epoch, or one without the other, drops only its entry, in
        // every store.
        let good_tag = "11".repeat(32);
        let bad_owners = [
            r#""tag": "xyz", "epoch": 1"#.to_owned(),
            r#""tag": 7, "epoch": 1"#.to_owned(),
            format!(r#""tag": "{}", "epoch": 1"#, "ab".repeat(31)),
            format!(r#""tag": "{good_tag}""#),
            r#""epoch": 2"#.to_owned(),
            format!(r#""tag": "{good_tag}", "epoch": -1"#),
            format!(r#""tag": "{good_tag}", "epoch": "2""#),
            format!(r#""tag": "{good_tag}", "epoch": 2.5"#),
            format!(r#""tag": "{good_tag}", "epoch": 99999999999999999999999"#),
            format!(r#""tag": "{good_tag}", "epoch": null"#),
        ];
        for bad in &bad_owners {
            let good = format!(r#""tag": "{good_tag}", "epoch": 3"#);
            let json = format!(
                r#"{{"lock_on_sleep": false,
                    "touch_id": {{"{a}": {{{bad}, "slot_id": "{slot}"}},
                                  "{b}": {{{good}, "slot_id": "{slot}"}}}},
                    "kdf_seen": {{"{a}": {{{bad}, "m_cost_kib": 1, "t_cost": 1, "p_cost": 1}},
                                  "{b}": {{"m_cost_kib": 1, "t_cost": 1, "p_cost": 1}}}},
                    "freshness_seen": {{"{a}": {{{bad}}}, "{b}": {{}}}},
                    "stale_vaults": {{"{a}": {{{bad}}}, "{b}": {{{good}}}}}}}"#
            );
            fs::write(&path, json).unwrap();
            let s = load_settings_from(dir.path());
            assert!(!s.lock_on_sleep, "{bad}");
            for (store, ids) in [
                ("touch_id", s.touch_id.keys().copied().collect::<Vec<_>>()),
                ("kdf_seen", s.kdf_seen.keys().copied().collect()),
                ("freshness_seen", s.freshness_seen.keys().copied().collect()),
                ("stale_vaults", s.stale_vaults.keys().copied().collect()),
            ] {
                assert_eq!(ids, [b], "{store} with {bad}");
            }
            assert_eq!(s.touch_id[&b].tag, Some(tag(0x11)));
            assert_eq!(s.touch_id[&b].epoch, Some(3));
        }
    }

    /// `plain_temp_dirs` (I-20): strings that are absolute paths only, de-duplicated and
    /// capped; a bad value empties only this key.
    #[test]
    fn plain_temp_dirs_settings_json_is_lenient() {
        let dir = tempfile::tempdir().unwrap();
        let load = |json: &str| {
            fs::write(dir.path().join(SETTINGS_FILE), json).unwrap();
            load_settings_from(dir.path())
        };
        let s = load(
            r#"{"lock_on_sleep": false,
                "plain_temp_dirs": ["/a", "relative", 7, null, "/b", "/a"]}"#,
        );
        assert!(!s.lock_on_sleep);
        assert_eq!(
            s.plain_temp_dirs,
            [PathBuf::from("/a"), PathBuf::from("/b")]
        );
        let many: Vec<String> = (0..40).map(|i| format!("\"/d/{i}\"")).collect();
        let s = load(&format!(r#"{{"plain_temp_dirs": [{}]}}"#, many.join(",")));
        assert_eq!(s.plain_temp_dirs.len(), crate::plain_temps::MAX_DIRS);
        let s = load(r#"{"lock_on_sleep": false, "plain_temp_dirs": "/a"}"#);
        assert!(!s.lock_on_sleep && s.plain_temp_dirs.is_empty());
        assert!(load("{}").plain_temp_dirs.is_empty());
    }

    /// `stale_vaults` (L-37): a bad entry is dropped alone, a bad value empties only this
    /// key, and a file from before the key reads as none flagged.
    #[test]
    fn stale_vaults_settings_json_is_lenient() {
        let dir = tempfile::tempdir().unwrap();
        let load = |json: &str| {
            fs::write(dir.path().join(SETTINGS_FILE), json).unwrap();
            load_settings_from(dir.path())
        };
        let good = vault_core::Uuid::new_v4();
        let s = load(&format!(
            r#"{{"lock_on_sleep": false, "stale_vaults": ["{good}", "not-a-uuid", 7, null]}}"#
        ));
        assert!(!s.lock_on_sleep);
        assert_eq!(
            s.stale_vaults,
            [(good, Tagged::unclaimed(StaleMark {}))].into(),
            "a list from before L-39 reads as unclaimed entries"
        );
        let s = load(r#"{"lock_on_sleep": false, "stale_vaults": 7}"#);
        assert!(!s.lock_on_sleep && s.stale_vaults.is_empty());
        let s = load(r#"{"lock_on_sleep": false, "auto_lock_minutes": 15}"#);
        assert!(!s.lock_on_sleep && s.stale_vaults.is_empty());
        assert_eq!(s.auto_lock_minutes, Some(15));
    }
}
