//! Edit mode ▸ TOTP field ▸ "Scan QR from image…" (specs/05-ui.md §2.3).
//!
//! The image decode runs on the background executor behind [`QrScanner`]
//! (tests use a fake).
//! Only `otpauth://totp` payloads that `Totp::parse_uri` accepts are used; the first one
//! fills the field. Payloads are secrets and never reach a toast or a log.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use gpui::Context;
use vault_core::{ExposeSecret as _, FieldKind, SecretString, Totp};
use vault_macos::MacError;

use super::icon_images::open_chooser;
use super::{AppState, Mode};

/// Decodes every QR code in an image file.
pub trait QrScanner: Send + Sync {
    /// Reads the image at `path` (no permission needed).
    fn scan_file(&self, path: &Path) -> Result<Vec<SecretString>, MacError>;
}

/// The real scanner (Vision on the image file).
#[cfg_attr(test, allow(dead_code))]
pub struct ImageScanner;

impl QrScanner for ImageScanner {
    fn scan_file(&self, path: &Path) -> Result<Vec<SecretString>, MacError> {
        vault_macos::scan_qr_from_image_file(path)
    }
}

#[cfg_attr(test, allow(dead_code))]
pub fn image_scanner() -> Arc<dyn QrScanner> {
    Arc::new(ImageScanner)
}

/// How long a scan waits for the decoder before it reports no code found (L-35).
pub const SCAN_DEADLINE: Duration = Duration::from_secs(10);

/// Toast when a scan is asked for while an abandoned decode still runs (L-35).
pub const STILL_SCANNING: &str = "Still finishing the previous scan.";

/// Holds `qr_decoding` set for the life of one background decode, cleared on return or
/// unwind.
struct DecodeGuard(Arc<AtomicBool>);

impl DecodeGuard {
    fn start(flag: Arc<AtomicBool>) -> Self {
        flag.store(true, Ordering::Release);
        Self(flag)
    }
}

impl Drop for DecodeGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The field a scan was started for.
#[derive(Debug, Clone, Copy)]
struct ScanTarget {
    session: u64,
    item: Option<vault_core::Uuid>,
    key: u64,
    /// `AppState::lock_gen` / `epoch` at the start: a lock or vault switch meanwhile
    /// makes the result void.
    lock_gen: u64,
    epoch: u64,
}

/// Whether `head` (the file's first bytes) starts with the PNG signature or the JPEG SOI
/// marker. Nothing else reaches the system image decoder (security review 2026-11-26
/// L-08; vault-macos repeats the check).
pub fn is_png_or_jpeg(head: &[u8]) -> bool {
    head.starts_with(b"\x89PNG\r\n\x1a\n") || head.starts_with(&[0xFF, 0xD8, 0xFF])
}

/// Largest image the scan hands to the decoder, in pixels (scan 2026-12-04 B): a full-screen
/// shot of a 6K display (6016 × 3384) fits. Each side is also capped at
/// [`crate::icon_image::MAX_SIDE`], the icon picker's limit. vault-macos refuses above 50 Mpx.
pub const MAX_SCAN_PIXELS: u64 = 24_000_000;

/// What the scan makes of the chosen file before the decoder sees it.
#[derive(Debug, PartialEq, Eq)]
enum ImageCheck {
    /// PNG or JPEG within the caps: decode it.
    Decode,
    /// Not PNG or JPEG, or not a regular file: "No TOTP QR code found".
    NotImage,
    /// Over [`MAX_SCAN_PIXELS`] or a side over `MAX_SIDE`, or a header that does not
    /// parse: "Could not read the image".
    Refused,
}

/// Checks the regular file at `path`: the first bytes with [`is_png_or_jpeg`], then the
/// size from its header against the caps. The file is opened once with
/// `vault_sync::open_user_file` (security scan 2026-12-05 finding 65): non-blocking, so a
/// FIFO or device swapped in never holds the scan, and no final symlink followed; a
/// symlink or any other non-regular file counts as not an image, like the icon picker's
/// check. Both checks read that one handle.
fn check_image(path: &Path) -> std::io::Result<ImageCheck> {
    use std::io::{Read as _, Seek as _};
    let mut file = match vault_sync::open_user_file(path) {
        Ok((file, _)) => file,
        Err(vault_sync::SyncError::NotARegularFile(_)) => return Ok(ImageCheck::NotImage),
        // Keeps the kind of an I/O error (a file gone since the pick is `NotFound`).
        Err(vault_sync::SyncError::Io { source, .. }) => return Err(source),
        Err(e) => return Err(std::io::Error::other(e)),
    };
    let mut head = Vec::with_capacity(8);
    (&mut file).take(8).read_to_end(&mut head)?;
    if !is_png_or_jpeg(&head) {
        return Ok(ImageCheck::NotImage);
    }
    file.rewind()?;
    Ok(if within_scan_caps(file) {
        ImageCheck::Decode
    } else {
        ImageCheck::Refused
    })
}

/// Width and height from the header only (allocation bounded like the icon picker's
/// header read), within `MAX_SIDE` per side and [`MAX_SCAN_PIXELS`] in all.
fn within_scan_caps(file: std::fs::File) -> bool {
    use crate::icon_image::{HEADER_ALLOC, MAX_SIDE};
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(HEADER_ALLOC);
    let mut reader = image::ImageReader::new(std::io::BufReader::new(file));
    reader.limits(limits);
    let dims = reader
        .with_guessed_format()
        .ok()
        .and_then(|r| r.into_dimensions().ok());
    dims.is_some_and(|(w, h)| {
        w > 0
            && h > 0
            && w <= MAX_SIDE
            && h <= MAX_SIDE
            && u64::from(w) * u64::from(h) <= MAX_SCAN_PIXELS
    })
}

/// [`QrScanner::scan_file`] behind [`check_image`]: a file that is not PNG or JPEG gives no
/// payloads ("No TOTP QR code found") and one over the caps an error ("Could not read the
/// image"), without the scanner seeing either.
fn scan_checked(scanner: &dyn QrScanner, path: &Path) -> Result<Vec<SecretString>, MacError> {
    match check_image(path) {
        Ok(ImageCheck::Decode) => scanner.scan_file(path),
        Ok(ImageCheck::NotImage) => Ok(Vec::new()),
        Ok(ImageCheck::Refused) => Err(MacError::Other("image too large or unreadable".into())),
        Err(e) => Err(MacError::Other(format!("could not read image: {e}"))),
    }
}

/// The first payload that is a valid `otpauth://totp` URI.
pub fn totp_payload(payloads: Vec<SecretString>) -> Option<SecretString> {
    payloads.into_iter().find(|p| {
        let uri = p.expose_secret().trim();
        uri.get(..14)
            .is_some_and(|s| s.eq_ignore_ascii_case("otpauth://totp"))
            && Totp::parse_uri(uri).is_ok()
    })
}

impl AppState {
    /// "Scan QR from image…" on the TOTP field `key`: the open panel, then the decode.
    pub fn scan_totp_qr_file(&mut self, key: u64, cx: &mut Context<Self>) {
        if !self.is_editing() || self.qr_scanning || self.decode_still_running(cx) {
            return;
        }
        // Taken before the panel opens: the user may cancel the edit meanwhile.
        let target = self.scan_target(key);
        // The icon picker's panel, limited to PNG and JPEG (L-08). Non-blocking; at most
        // one is up (the chooser refuses a second), and a lock closes it.
        let chooser = self.icon_images.chooser.clone();
        open_chooser(&chooser, cx, move |this: &mut Self, path, cx| {
            this.image_picked(target, path, cx)
        });
    }

    /// The open panel closed: decode the chosen file, unless it was cancelled, another
    /// scan is running, or the session ended while the panel was open.
    fn image_picked(&mut self, target: ScanTarget, path: Option<PathBuf>, cx: &mut Context<Self>) {
        if let Some(path) = path
            && !self.qr_scanning
            && !self.scan_outlived(&target)
            && !self.decode_still_running(cx)
        {
            self.run_scan(target, path, cx);
        }
    }

    /// Decodes the image at `path` into the TOTP field `key`: what the open panel's
    /// result does, minus the panel (tests).
    #[cfg(test)]
    pub fn scan_totp_qr_image(&mut self, key: u64, path: PathBuf, cx: &mut Context<Self>) {
        if !self.is_editing() || self.qr_scanning || self.decode_still_running(cx) {
            return;
        }
        let target = self.scan_target(key);
        self.run_scan(target, path, cx);
    }

    /// Row keys restart with every edit session: remember which session and item the
    /// scan was for, so a late result can never land in another item's field.
    fn scan_target(&self, key: u64) -> ScanTarget {
        ScanTarget {
            session: self.edit_session,
            item: self.edit_buffer().map(|b| b.item.id),
            key,
            lock_gen: self.lock_gen,
            epoch: self.epoch,
        }
    }

    /// True when the session the scan started in is gone (locked, re-locked or another
    /// vault opened): the result is then dropped without a toast or hint.
    fn scan_outlived(&self, target: &ScanTarget) -> bool {
        self.locked || self.lock_gen != target.lock_gen || self.epoch != target.epoch
    }

    /// Refuses a new scan while an abandoned decode (past its deadline, or from before a
    /// lock) is still running, with a toast: at most one decode is in flight (L-35).
    fn decode_still_running(&mut self, cx: &mut Context<Self>) -> bool {
        let running = self.qr_decoding.load(Ordering::Acquire);
        if running {
            self.show_toast(STILL_SCANNING, cx);
        }
        running
    }

    /// The scan in progress, if any, is abandoned (lock, vault switch): the button is
    /// usable again and its late result or deadline is discarded. A decode still running
    /// keeps `qr_decoding` set until it returns.
    pub(super) fn abandon_qr_scan(&mut self) {
        self.qr_scanning = false;
        self.qr_scan_gen = self.qr_scan_gen.wrapping_add(1);
    }

    /// Decodes the image file off the main thread. The result is awaited at most
    /// [`SCAN_DEADLINE`]: a crafted image can keep the decoder busy for hours (security
    /// review 2026-11-28 L-35), and the decoder cannot be interrupted, so after the
    /// deadline the scan counts as finding nothing and the decode's late result is dropped.
    fn run_scan(&mut self, target: ScanTarget, path: PathBuf, cx: &mut Context<Self>) {
        self.qr_scanning = true;
        self.qr_scan_gen = self.qr_scan_gen.wrapping_add(1);
        let scan_gen = self.qr_scan_gen;
        cx.notify();
        let scanner = self.qr.clone();
        let decoding = DecodeGuard::start(self.qr_decoding.clone());
        // Tests: a decode that has not returned yet, without blocking the test thread.
        #[cfg(test)]
        let gate = self.qr_gate.take();
        let task = cx.background_executor().spawn(async move {
            let _decoding = decoding;
            #[cfg(test)]
            if let Some(gate) = gate {
                gate.await.ok();
            }
            scan_checked(&*scanner, &path)
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            this.update(cx, |this, cx| {
                this.scan_finished(scan_gen, target, Some(result), cx);
            })
            .ok();
        })
        .detach();
        let deadline = cx.background_executor().timer(SCAN_DEADLINE);
        cx.spawn(async move |this, cx| {
            deadline.await;
            this.update(cx, |this, cx| {
                this.scan_finished(scan_gen, target, None, cx)
            })
            .ok();
        })
        .detach();
    }

    /// The decode returned (`Some`) or the deadline passed (`None`), whichever came first
    /// for the current scan; the other, and anything from an abandoned scan, is dropped.
    fn scan_finished(
        &mut self,
        scan_gen: u64,
        target: ScanTarget,
        result: Option<Result<Vec<SecretString>, MacError>>,
        cx: &mut Context<Self>,
    ) {
        if scan_gen != self.qr_scan_gen || !self.qr_scanning {
            // `result` (payloads are secrets) is dropped unread.
            return;
        }
        self.qr_scanning = false;
        self.qr_scanned(target, result.unwrap_or_else(|| Ok(Vec::new())), cx);
        cx.notify();
    }

    fn qr_scanned(
        &mut self,
        target: ScanTarget,
        result: Result<Vec<SecretString>, MacError>,
        cx: &mut Context<Self>,
    ) {
        if self.scan_outlived(&target) {
            // Locked meanwhile: `result` (payloads are secrets) is dropped unread.
            return;
        }
        match result {
            Ok(payloads) => match totp_payload(payloads) {
                Some(uri) => {
                    let same_session = self.edit_session == target.session;
                    let filled = match &mut self.mode {
                        Mode::Edit(b) | Mode::New(_, b)
                            if same_session && Some(b.item.id) == target.item =>
                        {
                            b.touch();
                            // Capped like typed input (§2.3).
                            b.field(target.key)
                                .is_some_and(|f| f.kind == FieldKind::Totp)
                                && b.fill_value(target.key, uri)
                        }
                        _ => false,
                    };
                    if !filled {
                        // `uri` is dropped (zeroized) here; nothing was written.
                        self.show_toast("Scan result discarded: field changed", cx);
                    } else {
                        self.show_toast("One-time code added from the image", cx);
                    }
                }
                None => self.show_toast("No TOTP QR code found in the image", cx),
            },
            // The error text names the file at most, never a payload; keep it out anyway.
            Err(_) => self.show_toast("Could not read the image", cx),
        }
        cx.notify();
    }
}

#[cfg(test)]
pub mod fake {
    use std::sync::Mutex;

    use super::*;

    /// Returns the queued result once, then an empty scan. Records the last file path
    /// it was asked to read.
    pub struct FakeScanner {
        pub result: Mutex<Option<Result<Vec<SecretString>, MacError>>>,
        pub last_file: Mutex<Option<PathBuf>>,
    }

    impl FakeScanner {
        pub fn returning(result: Result<Vec<SecretString>, MacError>) -> Arc<Self> {
            Arc::new(Self {
                result: Mutex::new(Some(result)),
                last_file: Mutex::new(None),
            })
        }
    }

    impl QrScanner for FakeScanner {
        fn scan_file(&self, path: &Path) -> Result<Vec<SecretString>, MacError> {
            *self.last_file.lock().unwrap() = Some(path.to_owned());
            self.result
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| Ok(Vec::new()))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use gpui::{AppContext as _, Entity, TestAppContext};
    use vault_core::{Field, FieldKind, Item, KdfParams, Uuid};
    use vault_sync::{NoopHooks, SyncedVault};

    use super::fake::FakeScanner;
    use super::*;
    use crate::state::EditBuffer;

    const VALID: &str = "otpauth://totp/Example:alice?secret=JBSWY3DPEHPK3PXP&issuer=Example";

    fn s(v: &str) -> SecretString {
        SecretString::new(v.to_owned())
    }

    /// An unlocked state editing an item with one empty TOTP field; returns its row key.
    fn editing(dir: &Path, cx: &mut TestAppContext) -> (Entity<AppState>, u64) {
        let vault = SyncedVault::create(
            &dir.join("t.vault"),
            &s("pw"),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let key = state.update(cx, |st, _| {
            st.install_unlocked_for_tests(vault);
            let mut item = Item::new("Example", st.device_id(), 1);
            item.fields = vec![Field::new("one-time code", FieldKind::Totp, s(""), 1)];
            st.mode = Mode::Edit(EditBuffer::new(item));
            st.edit_buffer().unwrap().keys[0]
        });
        (state, key)
    }

    /// A PNG header of `w × h` with no pixels, in `dir` (the fake scanner decodes it).
    fn png_sized(dir: &Path, w: u32, h: u32) -> PathBuf {
        let path = dir.join(format!("qr-{w}x{h}.png"));
        std::fs::write(&path, crate::icon_image::test_images::png_header_only(w, h)).unwrap();
        path
    }

    fn png(dir: &Path) -> PathBuf {
        png_sized(dir, 200, 200)
    }

    fn field_value(state: &Entity<AppState>, cx: &mut TestAppContext) -> String {
        state.read_with(cx, |st, _| {
            st.edit_buffer().unwrap().item.fields[0]
                .value
                .expose_secret()
                .clone()
        })
    }

    #[test]
    fn picks_the_first_valid_totp_uri() {
        let got = totp_payload(vec![
            s("https://example.com"),
            s("otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1"),
            s("otpauth://totp/broken"),
            s(VALID),
        ]);
        assert_eq!(got.unwrap().expose_secret(), VALID);
        assert!(totp_payload(vec![s("hello")]).is_none());
    }

    #[test]
    fn only_png_and_jpeg_magic_pass() {
        assert!(is_png_or_jpeg(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR"));
        assert!(is_png_or_jpeg(&[0xFF, 0xD8, 0xFF, 0xE0]));
        assert!(is_png_or_jpeg(&[0xFF, 0xD8, 0xFF, 0xDB]));
        for other in [
            &b"GIF89a"[..],
            b"%PDF-1.7",
            b"II*\0",
            b"\0\0\0\x18ftypheic",
            b"\x89PNG\r\n",
            &[0xFF, 0xD8],
            b"",
        ] {
            assert!(!is_png_or_jpeg(other), "{other:?}");
        }
    }

    /// A file that is not PNG or JPEG never reaches the decoder: it is refused like an
    /// image without a code. PNG and JPEG files are handed on.
    #[gpui::test]
    fn non_image_is_refused_before_the_decoder(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        let gif = dir.path().join("qr.gif");
        std::fs::write(&gif, b"GIF89a\x01\0\x01\0").unwrap();
        let named_png = dir.path().join("fake.png");
        std::fs::write(&named_png, b"<svg xmlns='http://www.w3.org/2000/svg'/>").unwrap();
        for path in [gif, named_png, dir.path().to_owned()] {
            let fake = FakeScanner::returning(Ok(vec![s(VALID)]));
            state.update(cx, |st, cx| {
                st.set_qr_scanner(fake.clone());
                st.scan_totp_qr_image(key, path.clone(), cx);
            });
            cx.run_until_parked();
            assert!(
                fake.last_file.lock().unwrap().is_none(),
                "{path:?} not decoded"
            );
            assert_eq!(toast(&state, cx), "No TOTP QR code found in the image");
            assert_eq!(field_value(&state, cx), "");
        }

        let jpeg = dir.path().join("qr.jpg");
        std::fs::write(&jpeg, crate::icon_image::test_images::jpeg(8, 8)).unwrap();
        for path in [jpeg, png(dir.path())] {
            let fake = FakeScanner::returning(Ok(Vec::new()));
            state.update(cx, |st, cx| {
                st.set_qr_scanner(fake.clone());
                st.scan_totp_qr_image(key, path.clone(), cx);
            });
            cx.run_until_parked();
            assert_eq!(
                fake.last_file.lock().unwrap().as_deref(),
                Some(path.as_path())
            );
        }
    }

    /// A symlink is not followed, even to a real PNG with a code: the decoder never sees
    /// it, as for any non-regular file (the icon picker refuses symlinks the same way).
    #[gpui::test]
    fn symlink_to_a_png_is_refused(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        let real = png(dir.path());
        let link = dir.path().join("link.png");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let fake = FakeScanner::returning(Ok(vec![s(VALID)]));
        state.update(cx, |st, cx| {
            st.set_qr_scanner(fake.clone());
            st.scan_totp_qr_image(key, link, cx);
        });
        cx.run_until_parked();
        assert!(fake.last_file.lock().unwrap().is_none(), "link not decoded");
        assert_eq!(toast(&state, cx), "No TOTP QR code found in the image");
        assert_eq!(field_value(&state, cx), "");

        // Control: the real file behind it is decoded.
        state.update(cx, |st, cx| st.scan_totp_qr_image(key, real.clone(), cx));
        cx.run_until_parked();
        assert_eq!(
            fake.last_file.lock().unwrap().as_deref(),
            Some(real.as_path())
        );
        assert_eq!(field_value(&state, cx), VALID);
    }

    /// Finding 65: a FIFO is refused at once (non-blocking open), the scan slot is free
    /// again, and the decoder never sees it.
    #[gpui::test]
    fn fifo_is_refused_promptly_and_frees_the_scan(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        let fifo = crate::bounded_read::test_fifo::Fifo::new(
            dir.path(),
            "pipe.png",
            Duration::from_secs(20),
        );
        let fake = FakeScanner::returning(Ok(vec![s(VALID)]));
        state.update(cx, |st, cx| {
            st.set_qr_scanner(fake.clone());
            st.scan_totp_qr_image(key, fifo.path.clone(), cx);
        });
        cx.run_until_parked();
        fifo.assert_prompt();
        assert!(fake.last_file.lock().unwrap().is_none(), "not decoded");
        assert_eq!(toast(&state, cx), "No TOTP QR code found in the image");
        state.read_with(cx, |st, _| {
            assert!(!st.qr_scanning && !st.qr_decoding.load(Ordering::Acquire))
        });
        // A file gone since the pick reads as before: "Could not read the image".
        let gone = dir.path().join("gone.png");
        assert!(matches!(
            check_image(&gone),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        ));
        state.update(cx, |st, cx| st.scan_totp_qr_image(key, gone, cx));
        cx.run_until_parked();
        assert_eq!(toast(&state, cx), "Could not read the image");
        assert!(fake.last_file.lock().unwrap().is_none());
    }

    /// "Scan QR from image…" opens the icon picker's panel, limited to PNG and JPEG.
    #[gpui::test]
    fn picker_is_limited_to_png_and_jpeg(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        let asked = std::rc::Rc::new(std::cell::RefCell::new(Vec::<String>::new()));
        let fake = FakeScanner::returning(Ok(vec![s(VALID)]));
        let picked = png(dir.path());
        state.update(cx, |st, cx| {
            st.set_qr_scanner(fake.clone());
            let asked = asked.clone();
            let picked = picked.clone();
            st.icon_images.chooser = std::rc::Rc::new(move |exts: &[&str], _prompt: &str, done| {
                asked
                    .borrow_mut()
                    .extend(exts.iter().map(|e| (*e).to_owned()));
                done(Some(picked.clone()));
                true
            });
            st.scan_totp_qr_file(key, cx);
        });
        cx.run_until_parked();
        assert_eq!(*asked.borrow(), ["png", "jpg", "jpeg"]);
        assert_eq!(field_value(&state, cx), VALID);
    }

    #[gpui::test]
    fn late_result_never_lands_in_another_edit(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        state.update(cx, |st, cx| {
            st.set_qr_scanner(FakeScanner::returning(Ok(vec![s(VALID)])));
            st.scan_totp_qr_image(key, png(dir.path()), cx);
            // Cancel, then edit another item whose TOTP field has the same row key.
            st.mode = Mode::View;
            let mut other = Item::new("Other", st.device_id(), 1);
            other.fields = vec![Field::new("one-time code", FieldKind::Totp, s(""), 1)];
            st.mode = Mode::Edit(EditBuffer::new(other));
            st.edit_session = st.edit_session.wrapping_add(1);
            assert_eq!(st.edit_buffer().unwrap().keys[0], key, "keys restart");
        });
        cx.run_until_parked();
        assert_eq!(field_value(&state, cx), "", "nothing written");
        state.read_with(cx, |st, _| {
            assert!(st.edit_buffer().unwrap().pushed.is_empty());
            assert_eq!(
                st.toast.as_ref().unwrap().message.as_ref(),
                "Scan result discarded: field changed"
            );
        });
    }

    fn toast(state: &Entity<AppState>, cx: &mut TestAppContext) -> String {
        state.read_with(cx, |st, _| st.toast.as_ref().unwrap().message.to_string())
    }

    #[gpui::test]
    fn image_scan_fills_the_field_it_was_started_for(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        // A second TOTP row that must stay untouched.
        let other = state.update(cx, |st, cx| {
            let mut k = 0;
            st.edit(cx, |b| k = b.add_field(FieldKind::Totp));
            k
        });
        let fake = FakeScanner::returning(Ok(vec![s("hello"), s(VALID)]));
        let path = png(dir.path());
        state.update(cx, |st, cx| {
            st.set_qr_scanner(fake.clone());
            st.scan_totp_qr_image(key, path.clone(), cx);
            assert!(st.qr_scanning);
        });
        cx.run_until_parked();
        assert_eq!(
            fake.last_file.lock().unwrap().as_deref(),
            Some(path.as_path())
        );
        assert_eq!(field_value(&state, cx), VALID);
        state.read_with(cx, |st, _| {
            let b = st.edit_buffer().unwrap();
            assert_eq!(b.field(other).unwrap().value.expose_secret(), "");
            assert_eq!(b.pushed, vec![key]);
            assert!(!st.qr_scanning);
        });
        let toast = toast(&state, cx);
        assert_eq!(toast, "One-time code added from the image");
        assert!(!toast.contains("JBSW"), "the secret never reaches a toast");
    }

    /// A scanned URI goes through the edit buffer's cap (§2.3).
    #[gpui::test]
    fn image_scan_is_capped(cx: &mut TestAppContext) {
        let limit = EditBuffer::FIELD_LIMIT_BYTES;
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        // Unknown query parameters are ignored, so this still parses.
        let long = format!("{VALID}&x={}", "a".repeat(limit));
        state.update(cx, |st, cx| {
            st.set_qr_scanner(FakeScanner::returning(Ok(vec![s(&long)])));
            st.scan_totp_qr_image(key, png(dir.path()), cx);
        });
        cx.run_until_parked();
        assert_eq!(field_value(&state, cx), long[..limit]);
        state.read_with(cx, |st, _| {
            let b = st.edit_buffer().unwrap();
            assert!(b.row_limited(key));
            assert_eq!(b.pushed, vec![key]);
        });
        assert_eq!(toast(&state, cx), "One-time code added from the image");
    }

    #[gpui::test]
    fn image_scan_none_found_unreadable_and_stale(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        let path = png(dir.path());

        state.update(cx, |st, cx| {
            st.set_qr_scanner(FakeScanner::returning(Ok(vec![s("https://x.example")])));
            st.scan_totp_qr_image(key, path.clone(), cx);
        });
        cx.run_until_parked();
        assert_eq!(toast(&state, cx), "No TOTP QR code found in the image");

        state.update(cx, |st, cx| {
            st.set_qr_scanner(FakeScanner::returning(Err(MacError::Other(
                "could not read image: /tmp/qr.png".into(),
            ))));
            st.scan_totp_qr_image(key, path.clone(), cx);
        });
        cx.run_until_parked();
        assert_eq!(toast(&state, cx), "Could not read the image");

        // Stale: the edit is replaced while the image is decoded.
        state.update(cx, |st, cx| {
            st.set_qr_scanner(FakeScanner::returning(Ok(vec![s(VALID)])));
            st.scan_totp_qr_image(key, path.clone(), cx);
            let mut other = Item::new("Other", st.device_id(), 1);
            other.fields = vec![Field::new("one-time code", FieldKind::Totp, s(""), 1)];
            st.mode = Mode::Edit(EditBuffer::new(other));
            st.edit_session = st.edit_session.wrapping_add(1);
        });
        cx.run_until_parked();
        assert_eq!(field_value(&state, cx), "", "nothing written");
        assert_eq!(toast(&state, cx), "Scan result discarded: field changed");
        assert_eq!(field_value(&state, cx), "");
    }

    #[gpui::test]
    fn scan_finishing_after_lock_is_dropped_silently(cx: &mut TestAppContext) {
        for found in [true, false] {
            {
                let dir = tempfile::tempdir().unwrap();
                let (state, key) = editing(dir.path(), cx);
                state.update(cx, |st, cx| {
                    st.set_qr_scanner(FakeScanner::returning(if found {
                        Ok(vec![s(VALID)])
                    } else {
                        Err(MacError::NotAvailable)
                    }));
                    st.scan_totp_qr_image(key, png(dir.path()), cx);
                    // Lock before the background scan delivers. Put a same-keyed edit
                    // back afterwards so a write would be observable.
                    st.lock(cx);
                    assert!(st.locked);
                    let mut item = Item::new("Example", st.device_id(), 1);
                    item.fields = vec![Field::new("one-time code", FieldKind::Totp, s(""), 1)];
                    st.mode = Mode::Edit(EditBuffer::new(item));
                    st.toast = None;
                });
                cx.run_until_parked();
                state.read_with(cx, |st, _| {
                    assert!(!st.qr_scanning, "spinner cleared");
                    assert!(st.toast.is_none(), "no toast over the unlock screen");
                    assert!(st.edit_buffer().unwrap().pushed.is_empty());
                });
                assert_eq!(field_value(&state, cx), "", "nothing written");
            }
        }
    }

    #[gpui::test]
    fn lock_while_the_open_panel_is_up_starts_no_decode(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        let fake = FakeScanner::returning(Ok(vec![s(VALID)]));
        state.update(cx, |st, cx| {
            st.set_qr_scanner(fake.clone());
            // Cancelled panel: nothing happens.
            let target = st.scan_target(key);
            st.image_picked(target, None, cx);
            assert!(!st.qr_scanning);
            // Panel resolves after a lock.
            let target = st.scan_target(key);
            st.lock(cx);
            st.image_picked(target, Some(png(dir.path())), cx);
            assert!(!st.qr_scanning, "no decode started");
        });
        cx.run_until_parked();
        assert!(fake.last_file.lock().unwrap().is_none(), "file never read");
        state.read_with(cx, |st, _| assert!(st.toast.is_none()));

        // Control: the same call while unlocked does decode.
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        let fake = FakeScanner::returning(Ok(vec![s(VALID)]));
        state.update(cx, |st, cx| {
            st.set_qr_scanner(fake.clone());
            let target = st.scan_target(key);
            st.image_picked(target, Some(png(dir.path())), cx);
        });
        cx.run_until_parked();
        assert_eq!(field_value(&state, cx), VALID);
    }

    /// L-35: a decode that never returns gives up after the deadline; one still running
    /// refuses a second; its late result is dropped; the button recovers.
    #[gpui::test]
    fn hung_decode_hits_the_deadline_and_blocks_a_second_decode(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        let fake = FakeScanner::returning(Ok(vec![s(VALID)]));
        let (release, gate) = futures::channel::oneshot::channel();
        state.update(cx, |st, cx| {
            st.set_qr_scanner(fake.clone());
            st.qr_gate = Some(gate);
            st.scan_totp_qr_image(key, png(dir.path()), cx);
        });
        cx.run_until_parked();
        cx.executor()
            .advance_clock(SCAN_DEADLINE - Duration::from_millis(1));
        state.read_with(cx, |st, _| assert!(st.qr_scanning, "still waiting"));
        cx.executor().advance_clock(Duration::from_millis(1));
        state.read_with(cx, |st, _| assert!(!st.qr_scanning, "button usable again"));
        assert_eq!(toast(&state, cx), "No TOTP QR code found in the image");
        // The abandoned decode still runs: a second scan is refused, not queued, however
        // often it is asked for (scan 2026-12-04 B: no decode piles up behind it).
        for _ in 0..5 {
            state.update(cx, |st, cx| {
                st.toast = None;
                st.scan_totp_qr_image(key, png(dir.path()), cx);
                assert!(!st.qr_scanning);
            });
            cx.run_until_parked();
            assert_eq!(toast(&state, cx), STILL_SCANNING);
            assert!(fake.last_file.lock().unwrap().is_none(), "no second decode");
        }
        // Its late result is discarded.
        release.send(()).unwrap();
        cx.run_until_parked();
        assert_eq!(field_value(&state, cx), "", "late result dropped");
        assert_eq!(toast(&state, cx), STILL_SCANNING);
        // Returned: scanning works again.
        state.update(cx, |st, cx| {
            st.set_qr_scanner(FakeScanner::returning(Ok(vec![s(VALID)])));
            st.scan_totp_qr_image(key, png(dir.path()), cx);
        });
        cx.run_until_parked();
        assert_eq!(field_value(&state, cx), VALID);
    }

    /// Scan 2026-12-04 B: an image over the pixel cap (or a side over 8192 px, the icon
    /// picker's cap) never reaches the decoder: "Could not read the image" at once, the
    /// button usable, the next scan decodes. At the cap (a 6K full-screen shot) it does.
    #[gpui::test]
    fn oversized_images_never_reach_the_decoder(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, key) = editing(dir.path(), cx);
        let jpeg_big = dir.path().join("big.jpg");
        std::fs::write(&jpeg_big, jpeg_header_only(7000, 7000)).unwrap();
        for path in [
            png_sized(dir.path(), 7000, 7000),
            png_sized(dir.path(), 6000, 4001),
            png_sized(dir.path(), 8193, 10),
            png_sized(dir.path(), 10, 100_000),
            jpeg_big,
        ] {
            let fake = FakeScanner::returning(Ok(vec![s(VALID)]));
            state.update(cx, |st, cx| {
                st.set_qr_scanner(fake.clone());
                st.scan_totp_qr_image(key, path.clone(), cx);
            });
            cx.run_until_parked();
            assert!(fake.last_file.lock().unwrap().is_none(), "{path:?}");
            assert_eq!(toast(&state, cx), "Could not read the image", "{path:?}");
            assert_eq!(field_value(&state, cx), "");
            state.read_with(cx, |st, _| assert!(!st.qr_scanning));
        }
        let fake = FakeScanner::returning(Ok(vec![s(VALID)]));
        let path = png_sized(dir.path(), 6000, 4000);
        state.update(cx, |st, cx| {
            st.set_qr_scanner(fake.clone());
            st.scan_totp_qr_image(key, path.clone(), cx);
        });
        cx.run_until_parked();
        assert_eq!(fake.last_file.lock().unwrap().as_deref(), Some(&*path));
        assert_eq!(field_value(&state, cx), VALID);
    }

    /// A baseline JPEG with only SOI and an SOF0 of `w × h` (3 components), then EOI.
    fn jpeg_header_only(w: u16, h: u16) -> Vec<u8> {
        let mut out = vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x11, 0x08];
        out.extend_from_slice(&h.to_be_bytes());
        out.extend_from_slice(&w.to_be_bytes());
        out.push(3);
        for id in 1..=3 {
            out.extend_from_slice(&[id, 0x11, 0]);
        }
        out.extend_from_slice(&[0xFF, 0xD9]);
        out
    }

    /// L-35: a lock or a vault switch resets the scanning flag at once, before the decode
    /// returns or the deadline passes.
    #[gpui::test]
    fn lock_and_vault_switch_reset_the_scanning_flag(cx: &mut TestAppContext) {
        for switch in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let (state, key) = editing(dir.path(), cx);
            let (release, gate) = futures::channel::oneshot::channel();
            state.update(cx, |st, cx| {
                st.qr_gate = Some(gate);
                st.scan_totp_qr_image(key, png(dir.path()), cx);
                assert!(st.qr_scanning);
                if switch {
                    let other = SyncedVault::create(
                        &dir.path().join("other.vault"),
                        &s("pw"),
                        KdfParams::for_tests(),
                        Uuid::new_v4(),
                        Arc::new(NoopHooks),
                    )
                    .unwrap();
                    st.install_unlocked_for_tests(other);
                } else {
                    st.lock(cx);
                }
                assert!(!st.qr_scanning, "reset by the {switch} switch");
                st.toast = None;
            });
            cx.executor().advance_clock(SCAN_DEADLINE);
            release.send(()).unwrap();
            cx.run_until_parked();
            state.read_with(cx, |st, _| {
                assert!(!st.qr_scanning);
                assert!(
                    st.toast.is_none(),
                    "deadline and result of the old scan dropped"
                );
            });
        }
    }
}
