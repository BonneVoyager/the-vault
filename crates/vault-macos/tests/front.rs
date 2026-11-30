//! `bring_key_or_main_window_to_front` (spec 04 §5c). `harness = false`
//! because AppKit windows and `MainThreadMarker` need the process main thread.
//!
//! Always run: false off the main thread, false with no window.
//! Run only in a GUI login session and without `VAULT_SKIP_GUI_TESTS`: shows
//! real windows for about three seconds and checks that ordered-out windows
//! (including one made key first) and panels are never picked or shown, that
//! the picked window ends up first among this process's windows with its
//! properties untouched, that a window with an attached sheet is raised
//! without `makeKeyWindow`, and (via `CGWindowListCopyWindowInfo`) that a
//! window which was behind another app's window before the call was in front
//! of every other app's normal-level window afterwards.
//!
//! Not asserted: activation and key status. A test binary started from a
//! terminal has no user interaction of its own, so `activate()` is refused
//! (measured) and both are printed only. Whether a real status-item click is
//! granted activation can only be checked by eye. The cross-app check only
//! applies when another app's window was in front before the call; otherwise
//! it prints that it was not exercised.

#[cfg(not(target_os = "macos"))]
fn main() {
    assert!(!vault_macos::bring_key_or_main_window_to_front());
    println!("test front ... ok (stub)");
}

#[cfg(target_os = "macos")]
fn main() {
    imp::main();
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::c_void;
    use std::time::{Duration, Instant};

    use objc2::rc::{Allocated, Retained};
    use objc2::runtime::AnyClass;
    use objc2::{MainThreadMarker, MainThreadOnly, msg_send};
    use objc2_app_kit::{
        NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSEventMask, NSWindow,
        NSWindowOcclusionState, NSWindowSharingType, NSWindowStyleMask,
    };
    use objc2_foundation::{
        NSArray, NSDate, NSDefaultRunLoopMode, NSDictionary, NSNumber, NSPoint, NSRect, NSSize,
        NSString,
    };
    use vault_macos::{bring_key_or_main_window_to_front, test_make_key_calls};

    // SAFETY: the signatures match the CoreGraphics headers
    // (CGWindow.h, CGSession.h): `CFDictionaryRef CGSessionCopyCurrentDictionary(void)`,
    // `CFArrayRef CGWindowListCopyWindowInfo(CGWindowListOption, CGWindowID)`
    // with both arguments `uint32_t`; a CFArrayRef is toll-free bridged to
    // NSArray.
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> *const c_void;
        fn CGWindowListCopyWindowInfo(option: u32, relative_to: u32) -> *mut NSArray<NSDictionary>;
    }
    // SAFETY: matches `void CFRelease(CFTypeRef cf)` in CFBase.h.
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const c_void);
    }

    const ON_SCREEN_ONLY: u32 = 1;

    /// Dispatches AppKit events for `secs` (activation and ordering arrive
    /// as events, which a bare NSRunLoop spin does not deliver).
    fn pump(app: &NSApplication, secs: f64) {
        let end = Instant::now() + Duration::from_secs_f64(secs);
        while Instant::now() < end {
            let until = NSDate::dateWithTimeIntervalSinceNow(0.05);
            // SAFETY: reading an immutable Foundation extern static.
            let mode = unsafe { NSDefaultRunLoopMode };
            if let Some(ev) = app.nextEventMatchingMask_untilDate_inMode_dequeue(
                NSEventMask::Any,
                Some(&until),
                mode,
                true,
            ) {
                app.sendEvent(&ev);
            }
        }
    }

    fn new_window(mtm: MainThreadMarker, x: f64, cls: Option<&AnyClass>) -> Retained<NSWindow> {
        let alloc: Allocated<NSWindow> = match cls {
            // SAFETY: `+[NSPanel alloc]` returns an uninitialised NSPanel, an
            // NSWindow subclass, so typing it as Allocated<NSWindow> is sound.
            Some(cls) => unsafe { msg_send![cls, alloc] },
            None => NSWindow::alloc(mtm),
        };
        // SAFETY: designated initializer with a valid rect, a defined style
        // mask and backing type.
        let w = unsafe {
            NSWindow::initWithContentRect_styleMask_backing_defer(
                alloc,
                NSRect::new(NSPoint::new(x, 200.0), NSSize::new(320.0, 200.0)),
                NSWindowStyleMask::Titled | NSWindowStyleMask::Closable,
                NSBackingStoreType::Buffered,
                false,
            )
        };
        // SAFETY: we hold a Retained, so AppKit must not also release it on close.
        unsafe { w.setReleasedWhenClosed(false) };
        w
    }

    /// (index of `window` among on-screen layer-0 windows of all apps, owner
    /// names of other apps' layer-0 windows in front of it, count of others).
    fn z_rank(window: &NSWindow) -> Option<(usize, Vec<String>, usize)> {
        // SAFETY: plain CoreGraphics query; the result is a +1 CFArray of
        // CFDictionary, toll-free bridged to NSArray<NSDictionary>, owned here.
        let raw = unsafe { CGWindowListCopyWindowInfo(ON_SCREEN_ONLY, 0) };
        // SAFETY: `raw` is a +1 reference from a Copy function (or NULL).
        let list: Retained<NSArray<NSDictionary>> = unsafe { Retained::from_raw(raw)? };
        let me = i64::from(std::process::id());
        let num = |d: &NSDictionary, key: &str| -> Option<i64> {
            let v = d.objectForKey(&*NSString::from_str(key))?;
            Some(v.downcast::<NSNumber>().ok()?.longLongValue())
        };
        let owner = |d: &NSDictionary| -> String {
            d.objectForKey(&*NSString::from_str("kCGWindowOwnerName"))
                .and_then(|v| v.downcast::<NSString>().ok())
                .map_or_else(|| "?".into(), |s| s.to_string())
        };
        let ours = window.windowNumber() as i64;
        let (mut idx, mut seen, mut found) = (0, Vec::new(), None);
        let mut above = Vec::new();
        for i in 0..list.count() {
            let d = list.objectAtIndex(i);
            if num(&d, "kCGWindowLayer") != Some(0) {
                continue;
            }
            if num(&d, "kCGWindowNumber") == Some(ours) {
                found = Some(idx);
                above = seen.clone();
            } else if num(&d, "kCGWindowOwnerPID") != Some(me) {
                seen.push(owner(&d));
            }
            idx += 1;
        }
        found.map(|i| (i, above, seen.len()))
    }

    pub fn main() {
        // Off the main thread: false, nothing touched.
        let off = std::thread::spawn(bring_key_or_main_window_to_front)
            .join()
            .unwrap();
        assert!(!off, "off the main thread");

        let mtm = MainThreadMarker::new().expect("harness = false runs on the main thread");
        let app = NSApplication::sharedApplication(mtm);
        // No window at all: false.
        assert!(!bring_key_or_main_window_to_front(), "no window");

        if std::env::var_os("VAULT_SKIP_GUI_TESTS").is_some() {
            println!("test front ... ok (GUI part ignored: VAULT_SKIP_GUI_TESTS)");
            return;
        }
        // SAFETY: plain CoreGraphics query; a non-NULL result is a +1 CF
        // object released right away.
        let session = unsafe { CGSessionCopyCurrentDictionary() };
        if session.is_null() {
            println!("test front ... ok (GUI part ignored: no window server session)");
            return;
        }
        // SAFETY: `session` is a non-NULL +1 reference from a Copy function.
        unsafe { CFRelease(session) };

        // Same policy as Vault with the Dock icon off (spec 04 §5b).
        assert!(app.setActivationPolicy(NSApplicationActivationPolicy::Accessory));
        app.finishLaunching();
        pump(&app, 0.2);

        // Never shown windows are not candidates: nothing is shown.
        let hidden = new_window(mtm, 900.0, None);
        assert!(
            !bring_key_or_main_window_to_front(),
            "only ordered-out windows"
        );
        assert!(!hidden.isVisible(), "ordered-out window stays out");

        // A visible panel is not a candidate either.
        let panel_cls = AnyClass::get(c"NSPanel").expect("AppKit is linked");
        let panel = new_window(mtm, 700.0, Some(panel_cls));
        panel.orderFront(None);
        pump(&app, 0.1);
        assert!(
            !bring_key_or_main_window_to_front(),
            "only a panel is visible"
        );

        // `a` is shown and made key, then ordered out: whether or not AppKit
        // still reports it as key, it must not be picked or shown again.
        let a = new_window(mtm, 100.0, None);
        let b = new_window(mtm, 300.0, None);
        b.orderFront(None);
        a.orderFront(None);
        a.makeKeyWindow();
        let a_was_key = app.keyWindow().is_some_and(|k| *k == *a);
        a.orderOut(None);
        pump(&app, 0.2);
        let sharing_before = b.sharingType();
        let before = z_rank(&b);
        let was_active = app.isActive();
        let keys_before = test_make_key_calls();

        assert!(
            bring_key_or_main_window_to_front(),
            "a visible titled window"
        );
        let mut trace = vec![z_rank(&b).map(|r| r.1)];
        for _ in 0..4 {
            pump(&app, 0.2);
            trace.push(z_rank(&b).map(|r| r.1));
        }
        println!("front: key window before orderOut was `a`: {a_was_key}");
        println!("front: other apps above over time {trace:?}");

        assert!(
            !a.isVisible(),
            "ordered-out (formerly key) window not shown"
        );
        assert!(!hidden.isVisible(), "ordered-out window not shown");
        assert!(b.isVisible(), "picked window visible");
        assert_eq!(test_make_key_calls(), keys_before + 1, "made key once");
        assert_eq!(
            b.sharingType(),
            sharing_before,
            "window properties untouched"
        );
        assert_eq!(b.sharingType(), NSWindowSharingType::ReadOnly);
        let ordered = app.orderedWindows();
        assert!(ordered.count() >= 1);
        assert_eq!(
            &*ordered.objectAtIndex(0),
            &*b,
            "front of this app's windows"
        );
        let active = app.isActive();
        println!(
            "front: active {was_active} -> {active}; key {}; occlusion visible {}; \
             z-rank (index, other-app windows above, other-app windows) {before:?} -> {:?}",
            b.isKeyWindow(),
            b.occlusionState().contains(NSWindowOcclusionState::Visible),
            z_rank(&b),
        );
        // Only meaningful when another app's window was in front before the
        // call. The window server applies the order asynchronously, and while
        // activation is refused the still-active app may put its own window
        // back on top later, so require "frontmost at some sample".
        match &before {
            Some((_, above, _)) if !above.is_empty() => assert!(
                trace.iter().flatten().any(|above| above.is_empty()),
                "was behind {above:?} and never came in front: {trace:?}"
            ),
            _ => println!(
                "front: nothing of another app was in front before; cross-app order not exercised"
            ),
        }
        if active {
            assert!(b.isKeyWindow(), "key once the app is active");
        }

        // With a sheet attached, the parent is raised but not made key (the
        // sheet keeps key status); the sheet itself is never picked.
        let sheet = new_window(mtm, 0.0, None);
        b.beginSheet_completionHandler(&sheet, None);
        pump(&app, 0.5);
        assert!(b.attachedSheet().is_some(), "sheet attached");
        let keys_before = test_make_key_calls();
        assert!(bring_key_or_main_window_to_front(), "parent with a sheet");
        assert_eq!(
            test_make_key_calls(),
            keys_before,
            "no makeKeyWindow on a sheet's parent"
        );
        assert!(b.isVisible());
        b.endSheet(&sheet);
        pump(&app, 0.3);

        for w in [&a, &b, &panel, &hidden, &sheet] {
            w.close();
        }
        pump(&app, 0.1);
        println!("test front ... ok");
    }
}
