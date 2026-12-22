//! The key-offer prompt's box (05 §3, owner decision 2026-12-22 on review W-b): placed as
//! the other sync banners, every control reachable at the main window's minimum widths and
//! the Larger text size, Tab order field → Continue → Not now, Enter submits.

use std::time::Duration;

use gpui::{Bounds, Focusable as _, Pixels, TestAppContext, VisualTestContext, point, px, size};

use super::sync_banners::BANNER_TOP;
use super::tests::{PW, drags_from, open};
use crate::state::{Busy, TextSize};
use crate::ui;

fn frame(vcx: &mut VisualTestContext) {
    vcx.update(|window, _| window.refresh());
    vcx.run_until_parked();
}

fn bounds(key: &'static str, vcx: &mut VisualTestContext) -> Bounds<Pixels> {
    vcx.debug_bounds(key)
        .unwrap_or_else(|| panic!("{key} not rendered"))
}

fn near(a: Pixels, b: Pixels) -> bool {
    (a.as_f32() - b.as_f32()).abs() < 0.5
}

fn inside(outer: Bounds<Pixels>, inner: Bounds<Pixels>) -> bool {
    let e = px(0.5);
    inner.left() >= outer.left() - e
        && inner.right() <= outer.right() + e
        && inner.top() >= outer.top() - e
        && inner.bottom() <= outer.bottom() + e
}

#[gpui::test]
fn key_offer_box_fits_takes_tab_in_order_and_submits_on_enter(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, main, mut vcx) = open(true, dir.path(), cx);
    vcx.update(|w, _| w.activate_window());
    state.update(&mut vcx, |s, cx| {
        s.set_reduce_motion(true, cx);
        s.sync.key_offer = true;
        cx.notify();
    });
    frame(&mut vcx);
    for (text, sidebar) in [
        (TextSize::Default, true),
        (TextSize::Larger, true),
        (TextSize::Larger, false),
    ] {
        state.update(&mut vcx, |s, cx| {
            s.update_settings(cx, |st| st.text_size = text);
            if s.sidebar_visible() != sidebar {
                s.toggle_sidebar(cx);
            }
        });
        let (w, h) = ui::main_min_size(sidebar);
        vcx.simulate_resize(size(px(w), px(h)));
        frame(&mut vcx);
        let at = format!("{text:?} sidebar {sidebar} {w}x{h}");
        let detail = bounds("detail-column", &mut vcx);
        let banners = bounds("sync-banners", &mut vcx);
        let boxed = bounds("banner-key-offer", &mut vcx);
        assert!(near(banners.top() - detail.top(), px(BANNER_TOP)), "{at}");
        assert!(near(boxed.top(), banners.top()), "{at}: the only banner");
        assert!(inside(detail, boxed), "{at}: {boxed:?} in {detail:?}");
        assert!(boxed.bottom() <= px(h), "{at}: {boxed:?}");
        for key in ["key-offer-submit", "key-offer-dismiss"] {
            let b = bounds(key, &mut vcx);
            assert!(inside(boxed, b), "{at}: {key} {b:?} in {boxed:?}");
            assert!(b.size.width > px(40.), "{at}: {key} {b:?}");
        }
        // The box is a control: no window drag from it, even in the title band.
        let on_box = point(boxed.left() + px(20.), boxed.top() + px(4.));
        assert_eq!(drags_from(on_box, &mut vcx), 0, "{at}");
    }

    // Tab order: field → Continue → Not now.
    let input = main.read_with(&vcx, |m, _| m.key_input.clone());
    let [submit, dismiss] = main.read_with(&vcx, |m, _| m.offer_focus.clone());
    vcx.update(|w, cx| ui::focus_input(&input, w, cx));
    frame(&mut vcx);
    assert!(vcx.update(|w, cx| input.read(cx).focus_handle(cx).is_focused(w)));
    for next in [&submit, &dismiss] {
        vcx.update(|w, cx| w.focus_next(cx));
        frame(&mut vcx);
        assert!(vcx.update(|w, _| next.is_focused(w)));
    }

    // Enter in the field submits: the step runs under "Checking password…".
    vcx.update(|w, cx| ui::focus_input(&input, w, cx));
    vcx.simulate_input(PW);
    let work = Duration::from_secs(2);
    state.update(&mut vcx, |s, _| s.fake_work_time = work);
    vcx.simulate_keystrokes("enter");
    vcx.run_until_parked();
    assert_eq!(
        state.read_with(&vcx, |s, _| s.busy),
        Some(Busy::Reverifying)
    );
    frame(&mut vcx);
    assert!(
        vcx.debug_bounds("busy-button Checking password\u{2026}")
            .is_some()
    );
    state.update(&mut vcx, |s, _| s.fake_work_time = Duration::ZERO);
    vcx.executor().advance_clock(work);
    vcx.run_until_parked();
    // No copy was really offered: the step finds none and the prompt goes.
    state.read_with(&vcx, |s, _| {
        assert!(s.busy.is_none() && !s.sync.offers_key());
    });
}

/// "Not now" hides the box; nothing else changes.
#[gpui::test]
fn not_now_hides_the_box(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _main, mut vcx) = open(true, dir.path(), cx);
    state.update(&mut vcx, |s, cx| {
        s.sync.key_offer = true;
        cx.notify();
    });
    frame(&mut vcx);
    let dismiss = bounds("key-offer-dismiss", &mut vcx);
    vcx.simulate_click(dismiss.center(), gpui::Modifiers::none());
    frame(&mut vcx);
    assert!(state.read_with(&vcx, |s, _| !s.sync.key_offer));
    assert!(vcx.debug_bounds("banner-key-offer").is_none());
}
