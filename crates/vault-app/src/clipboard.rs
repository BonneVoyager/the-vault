//! Clipboard with auto-clear (specs/05-ui.md §2.3, §3; specs/04-macos.md §3).
//!
//! [`copy_secret`] is the only place a secret field value reaches the system pasteboard.
//! It writes through vault-macos with `org.nspasteboard.ConcealedType`, so clipboard
//! managers skip the entry. ⌘C/⌘X in a revealed sensitive editor input are routed here
//! too (`ui::route_input_copy`); the toolkit's own Copy writes plain text, so every other
//! revealable input must refuse it (`ui::refuse_plain_copy`). Notes text is plain by spec.
//! [`Clipboard`] remembers the pasteboard's change count right after our write and later
//! clears only if that count is unchanged, so a value the user copied from another app is
//! never wiped.
//!
//! Security scan 2026-12-05 (55): that count also goes to `clipboard.json` in the support
//! folder ([`ClipboardMark`]), with the boot time and nothing else, so a launch after a
//! crash, kill or power loss inside the clear window clears the leftover
//! ([`clear_leftover_at_launch`]). The pasteboard's change count restarts with the login
//! session, so a mark from another boot is never acted on.

use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use serde::{Deserialize, Serialize};
use vault_core::SecretString;
use vault_macos::ChangeCount;

use crate::clock::boot_secs;
use crate::persist;

/// Writes `text` to the system pasteboard as a concealed entry. `None` if AppKit refused it.
#[cfg_attr(test, allow(dead_code))]
pub fn copy_secret(text: &SecretString) -> Option<ChangeCount> {
    vault_macos::Clipboard::write_concealed(text)
}

/// The pasteboard, abstracted so tests can observe and simulate other writers.
pub trait Pasteboard {
    /// Writes `text` and returns the change count right after the write, or `None` if
    /// the write failed.
    fn write_concealed(&self, text: &SecretString) -> Option<ChangeCount>;
    /// Clears the pasteboard only if its change count is still `cc`.
    fn clear_if_unchanged(&self, cc: ChangeCount);
}

/// The real macOS pasteboard via vault-macos. Tests use the fake.
#[cfg_attr(test, allow(dead_code))]
pub struct SystemPasteboard;

impl Pasteboard for SystemPasteboard {
    fn write_concealed(&self, text: &SecretString) -> Option<ChangeCount> {
        copy_secret(text)
    }

    fn clear_if_unchanged(&self, cc: ChangeCount) {
        vault_macos::Clipboard::clear_if_unchanged(cc);
    }
}

/// What the launch clear asks of the pasteboard; apart from [`Pasteboard`] so the copy
/// path's test doubles need nothing new.
pub trait LaunchPasteboard {
    fn change_count(&self) -> ChangeCount;
    fn has_concealed_type(&self) -> bool;
    fn clear_if_unchanged(&self, cc: ChangeCount);
}

impl LaunchPasteboard for SystemPasteboard {
    fn change_count(&self) -> ChangeCount {
        vault_macos::Clipboard::change_count()
    }

    fn has_concealed_type(&self) -> bool {
        vault_macos::Clipboard::has_concealed_type()
    }

    fn clear_if_unchanged(&self, cc: ChangeCount) {
        vault_macos::Clipboard::clear_if_unchanged(cc);
    }
}

/// `clipboard.json`: exactly these two keys. Never the text, its length, the item or
/// the field.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Mark {
    change_count: i64,
    boot_time: u64,
}

/// A mark file is a few dozen bytes; anything larger is not ours.
const MARK_MAX_BYTES: u64 = 1024;

/// The durable "we own pasteboard change count N" record (F-55), the second seam beside
/// [`Pasteboard`]: tests point it into a temp dir. Best effort throughout: a failure is
/// logged (never with pasteboard contents) and never fails a copy.
pub struct ClipboardMark {
    path: PathBuf,
    boot: Option<u64>,
}

impl ClipboardMark {
    pub fn new(path: PathBuf, boot_time: SystemTime) -> Self {
        Self {
            path,
            boot: boot_secs(boot_time),
        }
    }

    /// The mark in the support folder, for the running app.
    #[cfg_attr(test, allow(dead_code))]
    pub fn in_support_dir(dir: &Path) -> Self {
        Self::new(dir.join(persist::CLIPBOARD_FILE), vault_macos::boot_time())
    }

    /// 0600 through the private writer; a symlink at the path is refused.
    fn record(&self, cc: ChangeCount) {
        let Some(boot_time) = self.boot else {
            // No boot time, no usable mark: the launch check would refuse it anyway.
            self.remove();
            return;
        };
        let mark = Mark {
            change_count: cc.0,
            boot_time,
        };
        if let Err(e) = persist::write_json(&self.path, &mark) {
            log::warn!("could not record clipboard ownership: {e}");
            // An older mark holds an older count, which can no longer match; drop it anyway.
            self.remove();
        }
    }

    /// Removes the mark (a symlink is removed itself, never followed).
    fn remove(&self) {
        remove_mark(&self.path);
    }
}

fn remove_mark(path: &Path) {
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => log::warn!("could not remove the clipboard ownership record: {e}"),
    }
}

/// Reads a mark: a regular file at the path itself (not a symlink), small, exactly the
/// two keys. `read_capped` opens non-blocking and fstats the handle (regular file only),
/// so a FIFO swapped in after the check cannot block the launch; the path is checked
/// again afterwards, so a swap during the read is refused too.
fn read_mark(path: &Path) -> Option<Mark> {
    let identity = |m: fs::Metadata| m.is_file().then(|| (m.dev(), m.ino()));
    let before = identity(fs::symlink_metadata(path).ok()?)?;
    let bytes = vault_sync::read_capped(path, MARK_MAX_BYTES).ok()?;
    if identity(fs::symlink_metadata(path).ok()?)? != before {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

/// The launch clear, before any window and without a vault: clears the pasteboard only
/// when the mark at `path` is from this boot, the change count still equals it and the
/// entry is still concealed. The mark is removed in every case. True if it cleared.
pub fn clear_leftover(path: &Path, boot_time: SystemTime, board: &dyn LaunchPasteboard) -> bool {
    let mark = read_mark(path);
    let cleared = match (mark, boot_secs(boot_time)) {
        (Some(mark), Some(boot)) if mark.boot_time == boot => {
            let cc = ChangeCount(mark.change_count);
            let ours = board.change_count() == cc && board.has_concealed_type();
            if ours {
                board.clear_if_unchanged(cc);
            }
            ours
        }
        _ => false,
    };
    remove_mark(path);
    cleared
}

/// [`clear_leftover`] on the real pasteboard and support folder (main.rs, at launch).
#[cfg_attr(test, allow(dead_code))]
pub fn clear_leftover_at_launch() {
    let Some(dir) = persist::support_dir() else {
        return;
    };
    if clear_leftover(
        &dir.join(persist::CLIPBOARD_FILE),
        vault_macos::boot_time(),
        &SystemPasteboard,
    ) {
        log::info!("cleared a copied secret left on the clipboard by the last run");
    }
}

pub struct Clipboard {
    board: Box<dyn Pasteboard>,
    /// Change count after our last write, until it is cleared.
    ours: Option<ChangeCount>,
    /// Bumped on every copy, so a stale clear timer never clears a newer copy early.
    generation: u64,
    /// Where `ours` is also kept for the next launch; `None` in tests and without a
    /// support folder.
    mark: Option<ClipboardMark>,
}

impl Clipboard {
    pub fn new(board: Box<dyn Pasteboard>) -> Self {
        Self {
            board,
            ours: None,
            generation: 0,
            mark: None,
        }
    }

    /// Keeps the owned change count in `mark` as well (F-55).
    pub fn with_mark(mut self, mark: Option<ClipboardMark>) -> Self {
        self.mark = mark;
        self
    }

    /// Writes `text` and returns the generation to pass to [`Self::expire`], or `None`
    /// if the pasteboard refused the write.
    pub fn copy(&mut self, text: &SecretString) -> Option<u64> {
        self.generation = self.generation.wrapping_add(1);
        self.ours = self.board.write_concealed(text);
        if let Some(mark) = &self.mark {
            // After the write: the count is only known then (a crash in between leaves
            // the secret unmarked, as before F-55).
            match self.ours {
                Some(cc) => mark.record(cc),
                // A failed write leaves the pasteboard cleared (04 §3): nothing to own.
                None => mark.remove(),
            }
        }
        self.ours.map(|_| self.generation)
    }

    /// Clear timer fired: clears only if no newer copy happened since `generation`.
    pub fn expire(&mut self, generation: u64) {
        if generation == self.generation {
            self.clear_if_ours();
        }
    }

    /// Clears the pasteboard if nobody wrote to it since our copy. Called on lock.
    /// Either way our entry is settled, so the mark goes too.
    pub fn clear_if_ours(&mut self) {
        if let Some(cc) = self.ours.take() {
            self.board.clear_if_unchanged(cc);
            if let Some(mark) = &self.mark {
                mark.remove();
            }
        }
    }
}

#[cfg(test)]
pub mod fake {
    //! In-memory pasteboard with a change count, for tests.

    use std::cell::RefCell;
    use std::rc::Rc;

    use vault_core::ExposeSecret as _;

    use super::*;

    #[derive(Default)]
    pub struct Inner {
        pub text: Option<String>,
        pub change_count: i64,
        /// Whether the entry carries the concealed type (our writes do, others' do not).
        pub concealed: bool,
        /// Every `clear_if_unchanged` argument, in order.
        pub clear_calls: Vec<ChangeCount>,
    }

    #[derive(Clone, Default)]
    pub struct FakePasteboard(pub Rc<RefCell<Inner>>);

    impl FakePasteboard {
        pub fn contents(&self) -> Option<String> {
            self.0.borrow().text.clone()
        }

        pub fn change_count(&self) -> ChangeCount {
            ChangeCount(self.0.borrow().change_count)
        }

        pub fn clear_calls(&self) -> Vec<ChangeCount> {
            self.0.borrow().clear_calls.clone()
        }

        /// Another app writes to the pasteboard.
        pub fn set(&self, text: &str) {
            let mut p = self.0.borrow_mut();
            p.change_count += 1;
            p.text = Some(text.to_owned());
            p.concealed = false;
        }
    }

    impl Pasteboard for FakePasteboard {
        fn write_concealed(&self, text: &SecretString) -> Option<ChangeCount> {
            let mut p = self.0.borrow_mut();
            p.change_count += 1;
            p.text = Some(text.expose_secret().to_string());
            p.concealed = true;
            Some(ChangeCount(p.change_count))
        }

        fn clear_if_unchanged(&self, cc: ChangeCount) {
            let mut p = self.0.borrow_mut();
            p.clear_calls.push(cc);
            if p.change_count == cc.0 {
                p.change_count += 1;
                p.text = None;
                p.concealed = false;
            }
        }
    }

    impl LaunchPasteboard for FakePasteboard {
        fn change_count(&self) -> ChangeCount {
            FakePasteboard::change_count(self)
        }

        fn has_concealed_type(&self) -> bool {
            self.0.borrow().concealed
        }

        fn clear_if_unchanged(&self, cc: ChangeCount) {
            Pasteboard::clear_if_unchanged(self, cc);
        }
    }
}

#[cfg(test)]
mod tests {
    //! Security scan 2026-12-05 (55): the ownership mark and the launch clear.

    use std::os::unix::fs::PermissionsExt as _;
    use std::time::{Duration, UNIX_EPOCH};

    use super::fake::FakePasteboard;
    use super::*;

    const SECRET: &str = "correct-horse-7Qx!";

    fn boot() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_765_000_000)
    }

    fn mark_in(dir: &Path) -> (PathBuf, ClipboardMark) {
        let path = dir.join(persist::CLIPBOARD_FILE);
        (path.clone(), ClipboardMark::new(path, boot()))
    }

    fn clipboard(board: &FakePasteboard, mark: ClipboardMark) -> Clipboard {
        Clipboard::new(Box::new(board.clone())).with_mark(Some(mark))
    }

    fn secret() -> SecretString {
        SecretString::new(SECRET.into())
    }

    fn write_mark(path: &Path, change_count: i64, boot_time: SystemTime) {
        let json = format!(
            r#"{{"change_count": {change_count}, "boot_time": {}}}"#,
            boot_secs(boot_time).unwrap()
        );
        fs::write(path, json).unwrap();
    }

    #[test]
    fn copy_records_the_count_and_boot_time_only() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mark) = mark_in(dir.path());
        let board = FakePasteboard::default();
        let mut clip = clipboard(&board, mark);
        clip.copy(&secret()).unwrap();

        let bytes = fs::read(&path).unwrap();
        let text = String::from_utf8(bytes).unwrap();
        assert!(!text.contains(SECRET), "never the secret");
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let object = value.as_object().unwrap();
        let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, ["boot_time", "change_count"]);
        assert_eq!(object["change_count"], board.change_count().0);
        assert_eq!(object["boot_time"], boot_secs(boot()).unwrap());
        let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        // A newer copy replaces the mark with its own count.
        clip.copy(&secret()).unwrap();
        assert_eq!(
            read_mark(&path).unwrap().change_count,
            board.change_count().0
        );
    }

    #[test]
    fn expiry_lock_and_another_app_remove_the_mark() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mark) = mark_in(dir.path());
        let board = FakePasteboard::default();
        let mut clip = clipboard(&board, mark);

        // Timer expiry clears and removes.
        let generation = clip.copy(&secret()).unwrap();
        assert!(path.exists());
        clip.expire(generation);
        assert!(!path.exists(), "expiry");
        assert_eq!(board.contents(), None);

        // A stale timer does not touch a newer copy's mark.
        let old = clip.copy(&secret()).unwrap();
        clip.copy(&secret()).unwrap();
        clip.expire(old);
        assert!(path.exists(), "newer copy still owned");

        // Lock and quit both go through `clear_if_ours`.
        clip.clear_if_ours();
        assert!(!path.exists(), "lock / quit");

        // Another app wrote meanwhile: nothing cleared, the mark still goes.
        let generation = clip.copy(&secret()).unwrap();
        board.set("from another app");
        clip.expire(generation);
        assert!(!path.exists(), "no longer ours");
        assert_eq!(board.contents().as_deref(), Some("from another app"));
    }

    struct Refusing;
    impl Pasteboard for Refusing {
        fn write_concealed(&self, _: &SecretString) -> Option<ChangeCount> {
            None
        }
        fn clear_if_unchanged(&self, _: ChangeCount) {}
    }

    #[test]
    fn a_refused_copy_removes_the_mark() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mark) = mark_in(dir.path());
        write_mark(&path, 7, boot());
        let mut clip = Clipboard::new(Box::new(Refusing)).with_mark(Some(mark));
        assert_eq!(clip.copy(&secret()), None);
        assert!(!path.exists());
    }

    #[test]
    fn a_failed_mark_write_does_not_fail_the_copy() {
        let dir = tempfile::tempdir().unwrap();
        // The support folder's place is taken by a file: the mark cannot be written.
        let blocker = dir.path().join("support");
        fs::write(&blocker, b"").unwrap();
        let path = blocker.join(persist::CLIPBOARD_FILE);
        let board = FakePasteboard::default();
        let mut clip = clipboard(&board, ClipboardMark::new(path.clone(), boot()));
        let generation = clip.copy(&secret());
        assert!(generation.is_some(), "the copy succeeds");
        assert_eq!(board.contents().as_deref(), Some(SECRET));
        clip.expire(generation.unwrap());
        assert_eq!(board.contents(), None, "the in-process clear still works");

        // No boot time (sysctl failed): nothing written, the copy still works.
        let dir2 = tempfile::tempdir().unwrap();
        let path2 = dir2.path().join(persist::CLIPBOARD_FILE);
        let mut clip = clipboard(&board, ClipboardMark::new(path2.clone(), UNIX_EPOCH));
        assert!(clip.copy(&secret()).is_some());
        assert!(!path2.exists());
    }

    #[test]
    fn launch_clears_a_matching_leftover() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mark) = mark_in(dir.path());
        let board = FakePasteboard::default();
        // The app dies with the copy on the pasteboard: the mark is all that survives.
        let mut clip = clipboard(&board, mark);
        clip.copy(&secret()).unwrap();
        std::mem::forget(clip);

        assert!(clear_leftover(&path, boot(), &board));
        assert_eq!(board.contents(), None);
        assert!(!path.exists());
    }

    #[test]
    fn launch_leaves_the_pasteboard_unless_everything_matches() {
        let other_boot = boot() + Duration::from_secs(3600);
        type Setup = fn(&Path, &FakePasteboard);
        let cases: [(&str, Setup, SystemTime); 8] = [
            (
                "fifo",
                |p, _| {
                    let made = std::process::Command::new("mkfifo").arg(p).status();
                    assert!(made.unwrap().success());
                },
                boot(),
            ),
            (
                "another boot",
                |p, b| write_mark(p, b.change_count().0, boot()),
                other_boot,
            ),
            (
                "unknown boot now",
                |p, b| write_mark(p, b.change_count().0, boot()),
                UNIX_EPOCH,
            ),
            (
                "count changed",
                |p, b| write_mark(p, b.change_count().0 - 1, boot()),
                boot(),
            ),
            (
                "not concealed",
                |p, b| {
                    b.0.borrow_mut().concealed = false;
                    write_mark(p, b.change_count().0, boot());
                },
                boot(),
            ),
            (
                "corrupt",
                |p, _| fs::write(p, b"{\"change_count\": ").unwrap(),
                boot(),
            ),
            (
                "extra key",
                |p, b| {
                    let json = format!(
                        r#"{{"change_count": {}, "boot_time": {}, "text": "x"}}"#,
                        b.change_count().0,
                        boot_secs(boot()).unwrap()
                    );
                    fs::write(p, json).unwrap();
                },
                boot(),
            ),
            (
                "symlink",
                |p, b| {
                    let target = p.with_file_name("target.json");
                    write_mark(&target, b.change_count().0, boot());
                    std::os::unix::fs::symlink(&target, p).unwrap();
                },
                boot(),
            ),
        ];
        for (name, setup, now) in cases {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join(persist::CLIPBOARD_FILE);
            let board = FakePasteboard::default();
            Pasteboard::write_concealed(&board, &secret());
            setup(&path, &board);
            assert!(!clear_leftover(&path, now, &board), "{name}");
            assert_eq!(
                board.contents().as_deref(),
                Some(SECRET),
                "{name}: untouched"
            );
            assert!(board.clear_calls().is_empty(), "{name}: no clear call");
            assert!(fs::symlink_metadata(&path).is_err(), "{name}: mark removed");
            if name == "symlink" {
                let target = dir.path().join("target.json");
                assert!(target.exists(), "the link's target is left alone");
            }
        }

        // No mark at all: nothing happens.
        let dir = tempfile::tempdir().unwrap();
        let board = FakePasteboard::default();
        Pasteboard::write_concealed(&board, &secret());
        assert!(!clear_leftover(
            &dir.path().join("none.json"),
            boot(),
            &board
        ));
        assert_eq!(board.contents().as_deref(), Some(SECRET));
    }

    #[test]
    fn a_symlink_mark_is_not_written_through() {
        let dir = tempfile::tempdir().unwrap();
        let (path, mark) = mark_in(dir.path());
        let target = dir.path().join("elsewhere");
        fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        let board = FakePasteboard::default();
        let mut clip = clipboard(&board, mark);
        assert!(clip.copy(&secret()).is_some(), "the copy still succeeds");
        assert_eq!(fs::read(&target).unwrap(), b"keep");
    }
}
