//! Pasteboard with concealed writes and change-count-guarded clearing (spec 04 §3).

use secrecy::{ExposeSecret, SecretString};

/// `NSPasteboard.changeCount` right after one of our writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChangeCount(pub i64);

/// `public.utf8-plain-text` (`NSPasteboardTypeString`).
pub const PLAIN_TEXT_TYPE: &str = "public.utf8-plain-text";
/// Marker type that clipboard managers honour to skip an entry (nspasteboard.org).
pub const CONCEALED_TYPE: &str = "org.nspasteboard.ConcealedType";

/// The general pasteboard.
pub struct Clipboard;

/// While alive, every [`Clipboard`] call on the creating thread goes to a private
/// pasteboard from `pasteboardWithUniqueName` instead of the general one; dropping it
/// releases that pasteboard (`releaseGlobally`) and restores the general one. Only with
/// the `test-support` feature, so tests never read or overwrite the developer's real
/// clipboard (scan 2026-12-05, 80). Not `Send`: the override is thread-local.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub struct TestPrivatePasteboard {
    _thread_bound: std::marker::PhantomData<*const ()>,
}

#[cfg(feature = "test-support")]
impl Drop for TestPrivatePasteboard {
    fn drop(&mut self) {
        imp::end_private();
    }
}

impl Clipboard {
    /// Writes `text` as `public.utf8-plain-text` and marks the entry with
    /// `org.nspasteboard.ConcealedType` (empty value) so clipboard managers
    /// skip it. The marker is written before the text, and if either write
    /// fails the pasteboard is cleared before returning `None`. The write uses `NSPasteboardContentsCurrentHostOnly`, so the
    /// entry stays on this Mac and is not offered to Universal Clipboard.
    /// Returns the pasteboard's change count after the write, or
    /// `None` if AppKit refused to store a value (`setString:forType:` false).
    pub fn write_concealed(text: &SecretString) -> Option<ChangeCount> {
        imp::write_concealed(text.expose_secret()).map(ChangeCount)
    }

    /// Clears the pasteboard only if its change count is still `cc`, i.e.
    /// nobody has copied anything since our write.
    pub fn clear_if_unchanged(cc: ChangeCount) {
        imp::clear_if_unchanged(cc.0);
    }

    /// The pasteboard's current change count.
    pub fn change_count() -> ChangeCount {
        ChangeCount(imp::change_count())
    }

    /// Plain-text contents of the pasteboard. Test helper only.
    #[doc(hidden)]
    pub fn read_string() -> Option<String> {
        imp::read_string()
    }

    /// True if the pasteboard currently declares the concealed type. vault-app's launch
    /// check uses it to clear a secret a previous run left behind (scan 2026-12-05, 55).
    pub fn has_concealed_type() -> bool {
        imp::has_type(CONCEALED_TYPE)
    }

    /// Pasteboard type identifiers in the order `types` reports them. Test helper only.
    #[doc(hidden)]
    pub fn types() -> Vec<String> {
        imp::types()
    }

    /// Writes `text` as plain text without the concealed marker, simulating
    /// another app's copy. Only with the `test-support` feature: release
    /// builds have no way to put unconcealed text on the pasteboard
    /// (security review 2026-11-26, I-10).
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn test_write_plain_as_other_app(text: &str) -> Option<ChangeCount> {
        imp::write_plain(text).map(ChangeCount)
    }

    /// Redirects this thread's `Clipboard` calls to a fresh private pasteboard until the
    /// returned guard drops. Panics if this thread already has one.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn test_use_private_pasteboard() -> TestPrivatePasteboard {
        imp::begin_private();
        TestPrivatePasteboard {
            _thread_bound: std::marker::PhantomData,
        }
    }

    /// The general pasteboard's change count, even while a private pasteboard is in use.
    /// Reads only the counter, never the contents.
    #[cfg(feature = "test-support")]
    #[doc(hidden)]
    pub fn test_general_change_count() -> ChangeCount {
        ChangeCount(imp::general_change_count())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use objc2::rc::Retained;
    use objc2_app_kit::{NSPasteboard, NSPasteboardContentsOptions, NSPasteboardType};
    use objc2_foundation::NSString;

    use super::{CONCEALED_TYPE, PLAIN_TEXT_TYPE};

    /// The pasteboard `Clipboard` works on: the general one, or (tests only) this
    /// thread's private one.
    #[cfg(not(feature = "test-support"))]
    fn general() -> Retained<NSPasteboard> {
        NSPasteboard::generalPasteboard()
    }

    #[cfg(feature = "test-support")]
    thread_local! {
        static PRIVATE: std::cell::RefCell<Option<Retained<NSPasteboard>>> =
            const { std::cell::RefCell::new(None) };
    }

    #[cfg(feature = "test-support")]
    fn general() -> Retained<NSPasteboard> {
        PRIVATE
            .with_borrow(|p| p.clone())
            .unwrap_or_else(NSPasteboard::generalPasteboard)
    }

    #[cfg(feature = "test-support")]
    pub fn begin_private() {
        PRIVATE.with_borrow_mut(|p| {
            assert!(
                p.is_none(),
                "private pasteboard already in use on this thread"
            );
            *p = Some(NSPasteboard::pasteboardWithUniqueName());
        });
    }

    #[cfg(feature = "test-support")]
    pub fn end_private() {
        if let Some(pb) = PRIVATE.with_borrow_mut(Option::take) {
            // SAFETY: AppKit declares `releaseGlobally` as `oneway void` with no
            // arguments; `oneway` does not change the in-process call ABI, so a `()`
            // return is correct. The receiver is a live `&NSPasteboard` we own (a
            // unique-name one, never the general pasteboard), not used after this call.
            // objc2-app-kit skips `oneway` methods, hence the raw `msg_send!`.
            let () = unsafe { objc2::msg_send![&*pb, releaseGlobally] };
        }
    }

    #[cfg(feature = "test-support")]
    pub fn general_change_count() -> i64 {
        NSPasteboard::generalPasteboard().changeCount() as i64
    }

    fn pb_type(s: &str) -> Retained<NSPasteboardType> {
        NSString::from_str(s)
    }

    /// Plain write as another app would do it (test helper path).
    #[cfg(feature = "test-support")]
    fn declare_and_set(pb: &NSPasteboard, values: &[(&str, &str)]) -> Option<i64> {
        use objc2_foundation::NSArray;

        let types: Vec<Retained<NSString>> = values.iter().map(|(t, _)| pb_type(t)).collect();
        let types = NSArray::from_retained_slice(&types);
        // SAFETY: `declareTypes:owner:` with a nil owner is always valid; the
        // array holds NSStrings, which is what NSPasteboardType is.
        unsafe { pb.declareTypes_owner(&types, None) };
        let mut ok = true;
        for (t, v) in values {
            ok &= pb.setString_forType(&NSString::from_str(v), &pb_type(t));
        }
        ok.then(|| pb.changeCount() as i64)
    }

    pub fn write_concealed(text: &str) -> Option<i64> {
        let pb = general();
        // `currentHostOnly` keeps the entry off Universal Clipboard (macOS
        // 10.12+). `prepareForNewContentsWithOptions:` clears the pasteboard
        // like `clearContents`; `declareTypes:owner:` would clear it again
        // and drop the option, so the types are added by `setString:forType:`.
        pb.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
        // Marker first: a clipboard manager polling `changeCount` between the
        // two calls must never see the text without the concealed type. Stop
        // at the first failure and clear, so nothing half-written stays.
        for (t, v) in [(CONCEALED_TYPE, ""), (PLAIN_TEXT_TYPE, text)] {
            // The NSString copy of the secret is not zeroized; AppKit owns it
            // from here and the pasteboard server holds its own copy anyway.
            if !pb.setString_forType(&NSString::from_str(v), &pb_type(t)) {
                pb.clearContents();
                return None;
            }
        }
        Some(pb.changeCount() as i64)
    }

    #[cfg(feature = "test-support")]
    pub fn write_plain(text: &str) -> Option<i64> {
        declare_and_set(&general(), &[(PLAIN_TEXT_TYPE, text)])
    }

    pub fn clear_if_unchanged(cc: i64) {
        let pb = general();
        if pb.changeCount() as i64 == cc {
            pb.clearContents();
        }
    }

    pub fn change_count() -> i64 {
        general().changeCount() as i64
    }

    pub fn read_string() -> Option<String> {
        general()
            .stringForType(&pb_type(PLAIN_TEXT_TYPE))
            .map(|s| s.to_string())
    }

    pub fn types() -> Vec<String> {
        let Some(types) = general().types() else {
            return Vec::new();
        };
        (0..types.count())
            .map(|i| types.objectAtIndex(i).to_string())
            .collect()
    }

    pub fn has_type(t: &str) -> bool {
        let want = pb_type(t);
        general()
            .types()
            .is_some_and(|types| types.containsObject(&want))
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    //! In-memory fake pasteboard for non-macOS hosts.
    use std::sync::Mutex;

    use super::{CONCEALED_TYPE, PLAIN_TEXT_TYPE};
    use secrecy::zeroize::Zeroizing;

    struct Fake {
        change_count: i64,
        text: Option<Zeroizing<String>>,
        types: Vec<&'static str>,
    }

    static FAKE: Mutex<Fake> = Mutex::new(Fake {
        change_count: 0,
        text: None,
        types: Vec::new(),
    });

    fn with<R>(f: impl FnOnce(&mut Fake) -> R) -> R {
        let mut g = FAKE.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut g)
    }

    fn set(text: &str, types: Vec<&'static str>) -> i64 {
        with(|p| {
            p.change_count += 1;
            p.text = Some(Zeroizing::new(text.to_owned()));
            p.types = types;
            p.change_count
        })
    }

    pub fn write_concealed(text: &str) -> Option<i64> {
        Some(set(text, vec![CONCEALED_TYPE, PLAIN_TEXT_TYPE]))
    }

    #[cfg(feature = "test-support")]
    pub fn write_plain(text: &str) -> Option<i64> {
        Some(set(text, vec![PLAIN_TEXT_TYPE]))
    }

    pub fn clear_if_unchanged(cc: i64) {
        with(|p| {
            if p.change_count == cc {
                p.change_count += 1;
                p.text = None;
                p.types.clear();
            }
        });
    }

    pub fn change_count() -> i64 {
        with(|p| p.change_count)
    }

    pub fn read_string() -> Option<String> {
        with(|p| p.text.as_ref().map(|s| s.to_string()))
    }

    pub fn types() -> Vec<String> {
        with(|p| p.types.iter().map(|t| t.to_string()).collect())
    }

    pub fn has_type(t: &str) -> bool {
        with(|p| p.types.iter().any(|x| *x == t))
    }

    // No general pasteboard exists here: the fake is already private to the process.
    #[cfg(feature = "test-support")]
    pub fn begin_private() {}

    #[cfg(feature = "test-support")]
    pub fn end_private() {}

    #[cfg(feature = "test-support")]
    pub fn general_change_count() -> i64 {
        0
    }
}
