//! Best-effort exclusion of our windows from screen capture
//! (docs/research/2026-10-29-hardware-key-and-unlocked-state.md §2c).
//!
//! This sets `NSWindow.sharingType = NSWindowSharingNone`. Apple's current
//! documentation for `NSWindow.SharingType.none` says:
//!
//! > A legacy constant that macOS no longer uses. `NSWindowSharingNone` can
//! > cause content to not be available in certain sharing situations. Don't
//! > use this value to hide or omit content from being captured. Instead, use
//! > FairPlay Streaming (FPS).
//!
//! We set it as best effort only. It must not be relied on, or described to
//! users, as protection against screenshots or screen recording.
//!
//! The module also sizes the main window ([`set_min_content_size_for_view`],
//! [`set_key_window_min_content_size`]) and raises it
//! ([`bring_key_or_main_window_to_front`]).
//!
//! # Bringing a window to the front (macOS 14+ cooperative activation)
//!
//! From the macOS SDK headers (`NSApplication.h`, `NSRunningApplication.h`):
//! `-[NSApplication activateIgnoringOtherApps:]` is deprecated ("Use
//! NSApp.activate instead") and the `ignoringOtherApps` option "is deprecated
//! in macOS 14 and will have no effect". `-[NSApplication activate]` (macOS
//! 14+) only *requests* activation: "You shouldn't assume the app will be
//! active immediately after sending this message. The framework also does not
//! guarantee that the app will be activated at all." Cooperative activation
//! means the active app may first `yieldActivationToApplication:` to us; that
//! is the other app's call, so it is of no use to a status-item click.
//!
//! So [`bring_key_or_main_window_to_front`] requests activation with
//! `NSApp.activate()` and does not depend on it: it then orders the window
//! with `orderFrontRegardless` (front of its level even while the app is not
//! active, without changing the key or main window) and makes it key with
//! `makeKeyWindow` (AppKit keeps it as the key window for when activation
//! lands). `makeKeyAndOrderFront:` alone, which gpui uses, only orders the
//! window in front of the app's own windows while another app is active.
//! The activation policy, the app's hidden state, other windows and every
//! other window property (`sharingType` included) are left alone.

/// Sets `sharingType = NSWindowSharingNone` on `window`. Best effort only:
/// macOS no longer guarantees that this hides the window from capture (see
/// the module docs for Apple's note).
#[cfg(target_os = "macos")]
pub fn exclude_window_from_capture(window: &objc2_app_kit::NSWindow) {
    window.setSharingType(objc2_app_kit::NSWindowSharingType::None);
}

/// Applies [`exclude_window_from_capture`]'s setting to every window the
/// application currently has (`NSApp.windows`), for callers such as the gpui
/// app that cannot name an `NSWindow`. Call it again after opening a window.
///
/// Best effort only; see the module docs. Returns how many windows were
/// updated: 0 when not called on the main thread, and always 0 off macOS.
pub fn exclude_app_windows_from_capture() -> usize {
    imp::exclude_app_windows_from_capture()
}

/// Sets `contentMinSize` to `width` x `height` points on the window that
/// owns `ns_view`, if that window is main-style: titled (`styleMask` contains
/// `titled`), not an `NSPanel` subclass and not a sheet. gpui only sets a
/// window's minimum size at creation, so `vault-app` calls this when one
/// window's minimum changes at runtime (for example, the collapsed sidebar);
/// other windows are never touched.
///
/// If the window is currently smaller than the new minimum, AppKit grows it
/// to fit on its next resize pass; this function does not resize it itself.
///
/// Returns true if the size was applied. Returns false, without touching the
/// pointer, when not called on the main thread; false when the view has no
/// window or the window fails the filter; always false off macOS.
///
/// # Safety
///
/// When called on the main thread, `ns_view` must point to a live AppKit
/// `NSView` (for example the `ns_view` of gpui's `AppKitWindowHandle`) and
/// must stay valid for the duration of the call. The pointer is not retained
/// past the call.
pub unsafe fn set_min_content_size_for_view(
    ns_view: std::ptr::NonNull<std::ffi::c_void>,
    width: f64,
    height: f64,
) -> bool {
    // SAFETY: forwarded caller contract (see `# Safety`).
    unsafe { imp::set_min_content_size_for_view(ns_view, width, height) }
}

/// Like [`set_min_content_size_for_view`], for `NSApp.keyWindow`. Returns
/// false when there is no key window, it fails the main-style filter, the
/// call is off the main thread, or off macOS.
pub fn set_key_window_min_content_size(width: f64, height: f64) -> bool {
    imp::set_key_window_min_content_size(width, height)
}

/// Requests activation of this app and raises its main window above every
/// other app's windows, for the menu bar status item and the Dock reopen.
///
/// Candidates are visible, not miniaturized and main-style (titled, not an
/// `NSPanel`, not a sheet; the same style filter as
/// [`set_key_window_min_content_size`]). The window is `NSApp.keyWindow` if it
/// is a candidate, otherwise the frontmost candidate in `NSApp.orderedWindows`
/// (front to back, so the most recently ordered-front one). Hidden,
/// ordered-out and miniaturized windows are never picked, so nothing the user
/// put away is shown again.
///
/// Then, in order: `NSApp.activate()` (macOS 14+; `activateIgnoringOtherApps:`
/// only if the runtime lacks `activate`, which no supported macOS does), then
/// `orderFrontRegardless`, then `makeKeyWindow` if the window can become key
/// and has no attached sheet (a sheet stays key; its parent is only raised).
/// Activation is asynchronous and may be refused by the system; the window is
/// ordered to the front either way. See the module docs.
///
/// Returns true if a window was found and raised. Returns false when not on
/// the main thread, when no window passes the filter, and always off macOS.
pub fn bring_key_or_main_window_to_front() -> bool {
    imp::bring_key_or_main_window_to_front()
}

/// Test support: how many times [`bring_key_or_main_window_to_front`] sent
/// `makeKeyWindow` on this thread. Always 0 off macOS. Only with the
/// `test-support` feature.
#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn test_make_key_calls() -> u64 {
    imp::make_key_calls()
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::c_void;
    use std::ptr::NonNull;

    use objc2::rc::Retained;
    use objc2::runtime::{AnyClass, AnyObject, NSObjectProtocol};
    use objc2::{MainThreadMarker, msg_send};
    use objc2_app_kit::{NSApplication, NSWindow, NSWindowStyleMask};
    use objc2_core_foundation::CGSize;

    /// Titled, not an `NSPanel` (or subclass), not a sheet.
    fn is_main_style(window: &NSWindow, panel: Option<&AnyClass>) -> bool {
        window.styleMask().contains(NSWindowStyleMask::Titled)
            && !panel.is_some_and(|cls| window.isKindOfClass(cls))
            && !window.isSheet()
    }

    /// Applies the filter and the size; true if applied.
    fn apply(window: &NSWindow, width: f64, height: f64) -> bool {
        if !is_main_style(window, AnyClass::get(c"NSPanel")) {
            return false;
        }
        window.setContentMinSize(CGSize::new(width, height));
        true
    }

    /// # Safety
    /// See `super::set_min_content_size_for_view`.
    pub unsafe fn set_min_content_size_for_view(
        ns_view: NonNull<c_void>,
        width: f64,
        height: f64,
    ) -> bool {
        if MainThreadMarker::new().is_none() {
            return false;
        }
        // SAFETY: the caller guarantees `ns_view` points to a live NSView for
        // the duration of this call, and NSView is an Objective-C object.
        let view: &AnyObject = unsafe { ns_view.cast::<AnyObject>().as_ref() };
        // SAFETY: `-[NSView window]` takes no arguments and returns a
        // nullable NSWindow (autoreleased, retained here); we are on the main
        // thread as NSView requires.
        let window: Option<Retained<NSWindow>> = unsafe { msg_send![view, window] };
        window.is_some_and(|w| apply(&w, width, height))
    }

    pub fn set_key_window_min_content_size(width: f64, height: f64) -> bool {
        let Some(mtm) = MainThreadMarker::new() else {
            return false;
        };
        NSApplication::sharedApplication(mtm)
            .keyWindow()
            .is_some_and(|w| apply(&w, width, height))
    }

    pub fn bring_key_or_main_window_to_front() -> bool {
        let Some(mtm) = MainThreadMarker::new() else {
            return false;
        };
        let app = NSApplication::sharedApplication(mtm);
        let panel = AnyClass::get(c"NSPanel");
        // Shown (not ordered out, not app-hidden) and not in the Dock.
        let eligible =
            |w: &NSWindow| w.isVisible() && !w.isMiniaturized() && is_main_style(w, panel);
        let window = app.keyWindow().filter(|w| eligible(w)).or_else(|| {
            let ordered = app.orderedWindows();
            (0..ordered.count())
                .map(|i| ordered.objectAtIndex(i))
                .find(|w| eligible(w))
        });
        let Some(window) = window else {
            return false;
        };
        crate::activation::request(&app);
        window.orderFrontRegardless();
        // With a sheet attached the sheet stays key; the parent is only raised.
        if window.canBecomeKeyWindow() && window.attachedSheet().is_none() {
            #[cfg(feature = "test-support")]
            MAKE_KEY_CALLS.with(|c| c.set(c.get() + 1));
            window.makeKeyWindow();
        }
        true
    }

    #[cfg(feature = "test-support")]
    thread_local! {
        /// `makeKeyWindow` calls from `bring_key_or_main_window_to_front`.
        static MAKE_KEY_CALLS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    }

    #[cfg(feature = "test-support")]
    pub fn make_key_calls() -> u64 {
        MAKE_KEY_CALLS.with(std::cell::Cell::get)
    }

    pub fn exclude_app_windows_from_capture() -> usize {
        let Some(mtm) = MainThreadMarker::new() else {
            return 0;
        };
        let windows = NSApplication::sharedApplication(mtm).windows();
        let n = windows.count();
        for i in 0..n {
            super::exclude_window_from_capture(&windows.objectAtIndex(i));
        }
        n
    }
}

#[cfg(not(target_os = "macos"))]
mod imp {
    pub fn exclude_app_windows_from_capture() -> usize {
        0
    }

    /// # Safety
    /// Never dereferences the pointer.
    pub unsafe fn set_min_content_size_for_view(
        _ns_view: std::ptr::NonNull<std::ffi::c_void>,
        _width: f64,
        _height: f64,
    ) -> bool {
        false
    }

    pub fn set_key_window_min_content_size(_width: f64, _height: f64) -> bool {
        false
    }

    pub fn bring_key_or_main_window_to_front() -> bool {
        false
    }

    #[cfg(feature = "test-support")]
    pub fn make_key_calls() -> u64 {
        0
    }
}
