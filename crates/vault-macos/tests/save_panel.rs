//! `choose_save_path_async` and `cancel_panel` (spec 04 §3b; security scan
//! 2026-12-05 finding 54). AppKit panels need the process main thread, so
//! this binary uses `harness = false`. Like `tests/modal_queue.rs` it needs a
//! window server and is skipped without a GUI login session or with
//! `VAULT_SKIP_GUI_TESTS`. Every panel it shows is cancelled by the test
//! itself within about half a second; no click is needed.

#[cfg(not(target_os = "macos"))]
fn main() {
    let dir = std::env::temp_dir();
    assert!(!vault_macos::choose_save_path_async(
        "a.txt",
        Some(&dir),
        "Save",
        |_| panic!("stub never calls done")
    ));
    println!("test save_panel ... ok (stub)");
}

#[cfg(target_os = "macos")]
fn main() {
    imp::main();
}

#[cfg(target_os = "macos")]
mod imp {
    use std::cell::RefCell;
    use std::ffi::c_void;
    use std::path::PathBuf;
    use std::rc::Rc;
    use std::time::{Duration, Instant};

    use objc2::rc::Retained;
    use objc2::runtime::NSObjectProtocol;
    use objc2::{ClassType, MainThreadMarker};
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy, NSOpenPanel, NSSavePanel};
    use objc2_foundation::{NSDate, NSRunLoop};
    use vault_macos::{cancel_open_panel, cancel_panel, choose_file_async, choose_save_path_async};

    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    const NAME: &str = "Quarterly report (attachment).pdf";

    fn pump(d: Duration) {
        let start = Instant::now();
        while start.elapsed() < d {
            NSRunLoop::currentRunLoop().runUntilDate(&NSDate::dateWithTimeIntervalSinceNow(0.05));
        }
    }

    /// The visible save panel (not an open panel), if any.
    fn visible_save_panel(mtm: MainThreadMarker) -> Option<Retained<NSSavePanel>> {
        let windows = NSApplication::sharedApplication(mtm).windows();
        (0..windows.count())
            .map(|i| windows.objectAtIndex(i))
            .find(|w| {
                w.isVisible()
                    && w.isKindOfClass(NSSavePanel::class())
                    && !w.isKindOfClass(NSOpenPanel::class())
            })
            .and_then(|w| w.downcast::<NSSavePanel>().ok())
    }

    fn any_visible_panel(mtm: MainThreadMarker) -> bool {
        let windows = NSApplication::sharedApplication(mtm).windows();
        (0..windows.count()).any(|i| {
            let w = windows.objectAtIndex(i);
            w.isVisible() && w.isKindOfClass(NSSavePanel::class())
        })
    }

    type Calls = Rc<RefCell<Vec<Option<PathBuf>>>>;

    fn recorder() -> (Calls, impl FnOnce(Option<PathBuf>) + 'static) {
        let calls: Calls = Rc::default();
        let c = calls.clone();
        (calls, move |p| c.borrow_mut().push(p))
    }

    pub fn main() {
        // Off the main thread: refused before any GUI check (AppKit untouched).
        let off = std::thread::spawn(|| {
            choose_save_path_async(NAME, None, "Save", |_| panic!("never called"))
        });
        assert!(!off.join().unwrap(), "off main thread refused");
        println!("test save_off_main_thread_refused ... ok");

        if std::env::var_os("VAULT_SKIP_GUI_TESTS").is_some() {
            println!("test save_panel ... ignored (VAULT_SKIP_GUI_TESTS)");
            return;
        }
        // SAFETY: plain CoreGraphics query; a non-NULL result is a +1 CF
        // object released right away.
        let session = unsafe { CGSessionCopyCurrentDictionary() };
        if session.is_null() {
            println!("test save_panel ... ignored (no window server session)");
            return;
        }
        // SAFETY: `session` is a non-NULL +1 reference from a Copy function.
        unsafe { CFRelease(session) };
        let mtm = MainThreadMarker::new().expect("harness = false runs on the main thread");
        // Started after NSApplication init: that reads the executable's
        // folder, which takes tens of seconds in a crowded target/debug/deps.
        let app = NSApplication::sharedApplication(mtm);
        app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(60));
            eprintln!("test save_panel ... FAILED (hung)");
            std::process::exit(1);
        });
        let dir = tempfile::tempdir().expect("temp dir");

        // 1. Shown, one panel at a time, name field and folder as asked.
        let (calls, done) = recorder();
        assert!(choose_save_path_async(
            NAME,
            Some(dir.path()),
            "Save Copy",
            done
        ));
        assert!(
            !choose_save_path_async(NAME, None, "Save", |_| panic!("refused call")),
            "second save panel refused"
        );
        assert!(
            !choose_file_async(&["png"], "Choose", |_| panic!("refused call")),
            "open panel refused while the save panel is up"
        );
        pump(Duration::from_millis(300));
        let panel = visible_save_panel(mtm).expect("save panel visible");
        assert_eq!(panel.nameFieldStringValue().to_string(), NAME);
        assert_eq!(panel.prompt().to_string(), "Save Copy");
        assert!(panel.canCreateDirectories());
        let shown_dir = panel.directoryURL().and_then(|u| u.to_file_path());
        assert_eq!(
            shown_dir.map(|d| d.canonicalize().unwrap()),
            Some(dir.path().canonicalize().unwrap()),
            "starts in start_dir"
        );
        assert!(calls.borrow().is_empty(), "done not called while up");
        println!("test save_panel_shows_name_and_refuses_second ... ok");

        // 2. cancel_open_panel (the name lock calls) ends it synchronously and
        // the window is already ordered out when it returns.
        cancel_open_panel();
        assert_eq!(*calls.borrow(), vec![None], "done(None) inside cancel");
        assert_eq!(panel.nameFieldStringValue().to_string(), "", "name cleared");
        assert!(!panel.isVisible(), "ordered out at once");
        assert!(!any_visible_panel(mtm));
        pump(Duration::from_millis(200));
        assert_eq!(calls.borrow().len(), 1, "done called exactly once");
        println!("test cancel_open_panel_dismisses_save_panel ... ok");

        // 3. Slot is free: an open panel opens and cancel_panel closes it.
        let (calls, done) = recorder();
        assert!(choose_file_async(&["png"], "Choose", done), "slot freed");
        pump(Duration::from_millis(200));
        cancel_panel();
        assert_eq!(*calls.borrow(), vec![None]);
        assert!(!any_visible_panel(mtm));
        println!("test slot_freed_after_save_cancel ... ok");

        // 4. AppKit's own `cancel:` (what the Cancel button sends), without
        // our orderOut: does it order the window out before returning?
        let (calls, done) = recorder();
        assert!(choose_save_path_async(NAME, None, "Save", done));
        pump(Duration::from_millis(300));
        let panel = visible_save_panel(mtm).expect("save panel visible");
        // SAFETY: `cancel:` is the panel's Cancel button action and takes any
        // sender, nil included; main thread, retained panel.
        unsafe { panel.cancel(None) };
        let visible_after_cancel = panel.isVisible();
        println!(
            "  AppKit cancel: ran the handler synchronously: {}, window visible on return: {visible_after_cancel}",
            calls.borrow().len() == 1
        );
        assert_eq!(*calls.borrow(), vec![None], "user cancel gives None");
        assert!(
            !visible_after_cancel,
            "cancel: orders the window out at once"
        );
        pump(Duration::from_millis(200));
        assert!(!any_visible_panel(mtm));
        assert!(
            choose_save_path_async(NAME, None, "Save", |_| {}),
            "slot freed"
        );
        cancel_panel();
        println!("test user_cancel_gives_none ... ok");

        // The replace-existing confirmation is AppKit's and is not driven
        // here: `ok:` sent from code (nil sender) raises an Objective-C
        // exception on macOS 27, which would abort the process.

        // 5. Nothing up: cancel is a no-op.
        cancel_panel();
        assert!(!any_visible_panel(mtm));
        println!("test save_panel ... ok");
    }
}
