//! The key-offer prompt's box (05 §3, owner decision 2026-12-22 on review W-b): placed as
//! the other sync banners, every control reachable at the main window's minimum widths and
//! the Larger text size (in both wordings, scrolling the banners when the box is taller than
//! the column), Tab order field → Continue → Not now, Enter submits.

use std::time::Duration;

use gpui::{Bounds, Focusable as _, Pixels, TestAppContext, VisualTestContext, point, px, size};

use super::sync_banners::BANNER_TOP;
use super::tests::{PW, drags_from, open};
use crate::state::{Busy, KEY_OFFER, KEY_OFFER_KEEPS_KEY, TextSize};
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

/// One wheel step of `dy` over the banners.
fn scroll_banners(at: gpui::Point<Pixels>, dy: Pixels, vcx: &mut VisualTestContext) {
    vcx.simulate_event(gpui::ScrollEvent {
        position: at,
        delta: gpui::ScrollDelta::Pixels(point(px(0.), dy)),
        ..Default::default()
    });
    frame(vcx);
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
    // Both wordings (review 2026-12-23 M-13), the longer one also with a red line.
    let wordings = [
        (true, None),
        (false, None),
        (false, Some("Wrong password. Try again.")),
    ];
    for (replaces, error) in wordings {
        state.update(&mut vcx, |s, cx| {
            s.sync.offer_replaces_key = replaces;
            s.sync.key_offer_error = error.map(Into::into);
            cx.notify();
        });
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
            let at = format!("replaces {replaces} {error:?} {text:?} sidebar {sidebar} {w}x{h}");
            let detail = bounds("detail-column", &mut vcx);
            let banners = bounds("sync-banners", &mut vcx);
            let mut boxed = bounds("banner-key-offer", &mut vcx);
            assert!(near(banners.top() - detail.top(), px(BANNER_TOP)), "{at}");
            assert!(near(boxed.top(), banners.top()), "{at}: the only banner");
            // Taller than the column (the longer wording at Larger text in the smallest
            // window): the banners scroll, and scrolled down the whole box shows.
            let scrolled = boxed.bottom() > detail.bottom();
            if scrolled {
                scroll_banners(boxed.center(), px(-400.), &mut vcx);
                boxed = bounds("banner-key-offer", &mut vcx);
                assert!(boxed.top() < banners.top(), "{at}: scrolled");
            }
            // Taller than the column itself (with the red line): its end is in view.
            let visible = Bounds::from_corners(
                point(boxed.left(), boxed.top().max(detail.top())),
                boxed.bottom_right(),
            );
            assert!(inside(detail, visible), "{at}: {boxed:?} in {detail:?}");
            assert!(boxed.bottom() <= px(h), "{at}: {boxed:?}");
            for key in ["key-offer-submit", "key-offer-dismiss"] {
                let b = bounds(key, &mut vcx);
                assert!(inside(visible, b), "{at}: {key} {b:?} in {visible:?}");
                assert!(b.size.width > px(40.), "{at}: {key} {b:?}");
            }
            // The box is a control: no window drag from it, even in the title band.
            let on_box = point(visible.left() + px(20.), visible.top() + px(4.));
            assert_eq!(drags_from(on_box, &mut vcx), 0, "{at}");
            if scrolled {
                scroll_banners(boxed.center(), px(400.), &mut vcx);
            }
        }
    }
    state.update(&mut vcx, |s, cx| {
        s.sync.key_offer_error = None;
        cx.notify();
    });
    frame(&mut vcx);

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

/// Review 2026-12-23 M-13: the box draws the wording the state chose from the offers: the
/// key-replacing text while a listed copy would replace the key, the keep-key text when none
/// would; it changes in place as the offers do.
#[gpui::test]
fn the_box_draws_the_wording_for_the_kind_of_offer(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, _main, mut vcx) = open(true, dir.path(), cx);
    for (replaces, text, other) in [
        (false, KEY_OFFER_KEEPS_KEY, KEY_OFFER),
        (true, KEY_OFFER, KEY_OFFER_KEEPS_KEY),
        (false, KEY_OFFER_KEEPS_KEY, KEY_OFFER),
    ] {
        state.update(&mut vcx, |s, cx| {
            s.sync.key_offer = true;
            s.sync.offer_replaces_key = replaces;
            cx.notify();
        });
        frame(&mut vcx);
        let drawn = bounds("banner-key-offer", &mut vcx);
        let shown = vcx
            .debug_bounds(Box::leak(format!("key-offer-text {text}").into_boxed_str()))
            .unwrap_or_else(|| panic!("replaces {replaces}: {text}"));
        assert!(inside(drawn, shown), "replaces {replaces}");
        assert!(
            vcx.debug_bounds(Box::leak(
                format!("key-offer-text {other}").into_boxed_str()
            ))
            .is_none(),
            "replaces {replaces}: one wording"
        );
    }
}
