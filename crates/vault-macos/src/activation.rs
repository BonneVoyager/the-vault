//! Shared activation request for the status item and
//! `bring_key_or_main_window_to_front` (spec 04 §5c).
//!
//! `NSApp.activate()` (macOS 14+; the minimum is 15) only *requests*
//! activation: the system may refuse it or grant it late (cooperative
//! activation). `activateIgnoringOtherApps:` is used only if the runtime
//! lacks `activate`, which no supported macOS does; the check keeps an
//! unrecognised selector (an Objective-C exception, which must not reach
//! Rust) impossible. Never changes the activation policy.

#[cfg(target_os = "macos")]
pub(crate) fn request(app: &objc2_app_kit::NSApplication) {
    use objc2::runtime::NSObjectProtocol;
    use objc2::sel;

    if app.respondsToSelector(sel!(activate)) {
        app.activate();
    } else {
        #[allow(deprecated)]
        app.activateIgnoringOtherApps(true);
    }
}
