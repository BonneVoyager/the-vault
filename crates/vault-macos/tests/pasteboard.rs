//! Clipboard round-trip (spec 04 §8). Every test runs on a private pasteboard from
//! `pasteboardWithUniqueName` (`test-support` hook), never the developer's general
//! pasteboard, whose contents are neither read nor written (scan 2026-12-05, 80). Each
//! test checks that the general pasteboard's change count did not move.

use std::sync::Mutex;

use secrecy::SecretString;
use vault_macos::{CONCEALED_TYPE, Clipboard, PLAIN_TEXT_TYPE};

/// The private pasteboard is per thread on macOS; the non-macOS fake is one static,
/// so tests still take turns there.
static PASTEBOARD: Mutex<()> = Mutex::new(());

/// Runs `f` on a private pasteboard and asserts the general pasteboard's change count
/// (only the counter, never its contents) is the same afterwards.
fn on_private_pasteboard(f: impl FnOnce()) {
    let _g = PASTEBOARD.lock().unwrap_or_else(|e| e.into_inner());
    let general_before = Clipboard::test_general_change_count();
    {
        let _private = Clipboard::test_use_private_pasteboard();
        f();
    }
    assert_eq!(
        Clipboard::test_general_change_count(),
        general_before,
        "test touched the general pasteboard"
    );
}

#[test]
fn write_read_clear_round_trip() {
    on_private_pasteboard(|| {
        let secret = SecretString::new("vault-test-secret-\u{1F511}".to_owned());
        let cc = Clipboard::write_concealed(&secret).expect("write accepted");
        assert_eq!(Clipboard::change_count(), cc);
        assert_eq!(
            Clipboard::read_string().as_deref(),
            Some("vault-test-secret-\u{1F511}")
        );
        assert!(Clipboard::has_concealed_type());

        // Both types present, marker declared before the text (it is written
        // first, so no observer can see the text without it).
        let types = Clipboard::types();
        let pos = |t: &str| types.iter().position(|x| x == t);
        let (marker, plain) = (pos(CONCEALED_TYPE), pos(PLAIN_TEXT_TYPE));
        assert!(marker.is_some() && plain.is_some(), "{types:?}");
        assert!(marker < plain, "marker must precede text: {types:?}");
        // `currentHostOnly` cannot be asserted: NSPasteboard has no getter for the
        // contents options and adds no marker type for it (on a unique-name pasteboard
        // `types` is exactly [concealed, utf8-plain-text, NSStringPboardType]).

        Clipboard::clear_if_unchanged(cc);
        assert_eq!(Clipboard::read_string(), None);
        assert!(!Clipboard::has_concealed_type());
        assert!(Clipboard::types().is_empty());
    });
}

#[test]
fn external_change_is_not_cleared() {
    on_private_pasteboard(|| {
        let cc = Clipboard::write_concealed(&SecretString::new("ours".to_owned()))
            .expect("write accepted");
        let other = Clipboard::test_write_plain_as_other_app("someone else's copy")
            .expect("write accepted");
        assert_ne!(other, cc);

        Clipboard::clear_if_unchanged(cc);
        assert_eq!(
            Clipboard::read_string().as_deref(),
            Some("someone else's copy")
        );
        assert!(!Clipboard::has_concealed_type());
    });
}

#[test]
fn dropping_the_guard_returns_to_the_general_pasteboard() {
    on_private_pasteboard(|| {
        let cc = Clipboard::write_concealed(&SecretString::new("dummy".to_owned()))
            .expect("write accepted");
        assert_eq!(Clipboard::change_count(), cc);
    });
    // After the guard drops, Clipboard is back on the general pasteboard (counter only).
    assert_eq!(
        Clipboard::change_count(),
        Clipboard::test_general_change_count()
    );
}
