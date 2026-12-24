//! Headless pointer-cursor audit (debug test builds only).
//!
//! Rule under test: everything the user can click shows the pointer (hand) cursor, text
//! fields show the I-beam, disabled controls and plain content do not show the pointer.
//! `ui::Clickable` is how the app applies it.
//!
//! gpui's test platform keeps the cursor it was asked for in a private field, and test
//! windows build no accessibility tree, so neither can say which cursor an element shows.
//! gpui's element inspector can: in picking mode it reports the element under the mouse,
//! and its `DivInspectorState` holds that element's base style, including the cursor
//! (`mouse_cursor`), plus its bounds and element-id path.
//!
//! `scan` walks a grid over the window. At each point it steps down the hit-test stack
//! (inspector pick depth, driven by scroll events) until it reaches the first element
//! that sets a cursor. That is the rule gpui itself uses (`Frame::cursor_style`: the
//! topmost hovered hitbox with a cursor request wins; none means the arrow). Each point
//! is named after the topmost element under the mouse that is smaller than the window.
//!
//! Every clickable gpui element has an element id (`on_click` needs one), so every click
//! target shows up under its id. `check` then requires the pointer for every named element
//! except the non-clickable kinds listed in `rule`, which must not show it. A new click
//! target without the pointer therefore fails by name until it gets `.clickable()` or is
//! listed as not clickable.
//!
//! Limits: only `Div`-based elements are inspectable, so cursors set by custom elements
//! (none in vault-app) are invisible. Elements smaller than `STEP` in both directions
//! can fall between grid points. Hover-only cursor styles are not read.

#![cfg(all(test, debug_assertions))]

use std::cell::RefCell;
use std::collections::BTreeMap;

use gpui::{
    App, Bounds, CursorStyle, DivInspectorState, Empty, InspectorElementId, IntoElement as _,
    ParentElement as _, Pixels, PlatformInput, Point, ScrollDelta, ScrollEvent, VisualTestContext,
    Window, div, point, px, size,
};

thread_local! {
    /// What the inspector renderer saw for the active element in the last draw.
    static ACTIVE: RefCell<Option<Known>> = const { RefCell::new(None) };
}

/// Hooks gpui's inspector so each draw reports the active element. Once per app.
pub fn install(cx: &mut App) {
    cx.set_inspector_renderer(Box::new(|inspector, window, cx| {
        let id = inspector.active_element_id().cloned();
        let states = inspector.render_inspector_states(window, cx);
        // An active element that is not a Div records no state: keep its id anyway.
        ACTIVE.with(|a| {
            let mut a = a.borrow_mut();
            if a.is_none() {
                *a = id.map(|id| Known {
                    id,
                    cursor: None,
                    bounds: Bounds::default(),
                });
            }
        });
        div().children(states).into_any_element()
    }));
    cx.register_inspector_element(|_, _| {
        |id: InspectorElementId, state: &DivInspectorState, _: &mut Window, _: &mut App| {
            ACTIVE.with(|a| {
                *a.borrow_mut() = Some(Known {
                    id,
                    cursor: state.base_style.mouse_cursor,
                    bounds: state.bounds,
                })
            });
            Empty
        }
    });
}

#[derive(Clone, Debug)]
struct Known {
    id: InspectorElementId,
    cursor: Option<CursorStyle>,
    bounds: Bounds<Pixels>,
}

/// One element the scan named, with the cursor it showed and where.
#[derive(Clone, Debug)]
pub struct Hit {
    /// Element-id path without view ids, type names and code locations, e.g.
    /// `root.vault-root.unlock`.
    pub name: String,
    pub cursor: CursorStyle,
    /// The first grid point that showed this.
    pub at: Point<Pixels>,
    pub bounds: Bounds<Pixels>,
}

impl Hit {
    /// Whether `suffix` names this element or one of its ancestors: a dotted suffix
    /// must end the path or sit inside it; a single name matches any path segment or
    /// that segment's `kind` (so `copy` matches `copy-3` and its `label` child).
    pub fn matches(&self, suffix: &str) -> bool {
        if suffix.contains('.') {
            return self.name.ends_with(&format!(".{suffix}"))
                || self.name.contains(&format!(".{suffix}."));
        }
        self.name
            .split('.')
            .any(|seg| seg == suffix || kind_of(seg) == suffix)
    }

    /// The last segment's `kind_of`.
    pub fn kind(&self) -> &str {
        kind_of(self.name.rsplit('.').next().unwrap_or_default())
    }
}

/// A path segment without trailing `-<number>` parts: `edit-row-3` is `edit-row`.
fn kind_of(segment: &str) -> &str {
    let mut seg = segment;
    while let Some((head, tail)) = seg.rsplit_once('-') {
        if tail.is_empty() || !tail.bytes().all(|b| b.is_ascii_digit()) {
            break;
        }
        seg = head;
    }
    seg
}

/// Drops the noise gpui puts in element-id paths: view entity ids, type names,
/// gpui-component's derived child ids and code-location ids (file paths, whose dots
/// split them into several segments up to the `rs:<line>:<col>` one).
fn clean(path: &str) -> String {
    let mut out = Vec::new();
    let mut in_location = false;
    for s in path.split('.') {
        if in_location {
            in_location = !s.starts_with("rs:");
            continue;
        }
        if s.contains('/') {
            in_location = true;
            continue;
        }
        if s.contains("::") || s.contains(':') || is_view_id(s) {
            continue;
        }
        out.push(s);
    }
    out.join(".")
}

fn is_view_id(s: &str) -> bool {
    s.strip_prefix("view-")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

struct Scanner {
    known: Vec<Known>,
    /// Element seen at each pick depth for the previous point.
    previous: Vec<Option<usize>>,
}

impl Scanner {
    fn new() -> Self {
        Self {
            known: Vec::new(),
            previous: Vec::new(),
        }
    }

    /// Index of the inspector's active element, drawing only for one not seen yet.
    /// `hints` are tried first (the neighbouring point's stack usually matches).
    fn active(&mut self, hints: &[usize], window: &mut Window, cx: &mut App) -> Option<usize> {
        let is_active = |k: &Known, window: &mut Window, cx: &mut App| {
            window
                .with_inspector_state::<DivInspectorState, _>(Some(&k.id), cx, |_, _| ())
                .is_some()
        };
        for &h in hints {
            if is_active(&self.known[h], window, cx) {
                return Some(h);
            }
        }
        for i in 0..self.known.len() {
            if is_active(&self.known[i], window, cx) {
                return Some(i);
            }
        }
        // A new element: one draw records its state through the renderer.
        ACTIVE.with(|a| a.borrow_mut().take());
        window.draw(cx).clear(cx);
        let known = ACTIVE.with(|a| a.borrow_mut().take())?;
        self.known.push(known);
        Some(self.known.len() - 1)
    }

    fn scroll(at: Point<Pixels>, dy: f32, window: &mut Window, cx: &mut App) {
        window.dispatch_event(
            PlatformInput::Scroll(ScrollEvent {
                position: at,
                delta: ScrollDelta::Pixels(point(px(0.), px(dy))),
                ..Default::default()
            }),
            cx,
        );
    }

    /// The hit stack at `at`, topmost first, down to the first element with a cursor.
    fn stack(&mut self, at: Point<Pixels>, window: &mut Window, cx: &mut App) -> Vec<usize> {
        // Moves the mouse and goes back to pick depth 0 (the inspector clamps it), i.e.
        // the topmost element.
        Self::scroll(at, -100_000., window, cx);
        let mut out: Vec<usize> = Vec::new();
        let mut repeats = 0;
        for depth in 0..64 {
            let hints: Vec<usize> = [
                self.previous.get(depth).copied().flatten(),
                out.last().copied(),
            ]
            .into_iter()
            .flatten()
            .collect();
            let found = self.active(&hints, window, cx);
            if self.previous.len() <= depth {
                self.previous.resize(depth + 1, None);
            }
            self.previous[depth] = found;
            let Some(i) = found else {
                break;
            };
            if out.contains(&i) {
                // Hitboxes without an inspector id repeat the next element; at the
                // bottom of the stack the depth clamps and it repeats for good.
                repeats += 1;
                if repeats > 2 {
                    break;
                }
            } else {
                repeats = 0;
                out.push(i);
                if self.known[i].cursor.is_some() {
                    break;
                }
            }
            // One hitbox deeper (the inspector moves one layer per 36 px of scroll).
            Self::scroll(at, 36., window, cx);
        }
        out
    }
}

/// Grid step of the scan: every element at least this wide and tall contains a grid
/// point. vault's smallest click targets are 16 px (field grip) and 20 px (xsmall buttons).
const STEP: f32 = 12.;

/// Width the inspector panel takes from the window's content: the viewport minus the
/// widest element the inspector reports at the top-left corner (the window's root).
fn inspector_width(vcx: &mut VisualTestContext) -> Pixels {
    vcx.update(|window, cx| {
        window.toggle_inspector(cx);
        window.draw(cx).clear(cx);
        let mut scanner = Scanner::new();
        let stack = scanner.stack(point(px(1.), px(1.)), window, cx);
        let root = stack
            .iter()
            .map(|i| scanner.known[*i].bounds.size.width)
            .fold(px(0.), |a, b| if b > a { b } else { a });
        window.toggle_inspector(cx);
        window.draw(cx).clear(cx);
        window.viewport_size().width - root
    })
}

/// Scans the window and returns every element the scan named, once per cursor shown.
///
/// The window is widened by the inspector's panel while scanning, so the content keeps
/// its size and `Hit::at` points stay valid for clicks afterwards.
///
/// Cost: nearly all of it is gpui's, per grid point and pick depth. Each scroll event
/// that changes the inspector's active element refreshes the window, and gpui then runs
/// `InputRateTracker::record_input`, which `retain`s over every such event of the last
/// 100 ms: quadratic in the event rate, about half the scan's CPU. The other half is one
/// full window draw per element first seen.
pub fn scan(vcx: &mut VisualTestContext) -> Vec<Hit> {
    vcx.run_until_parked();
    let viewport = vcx.update(|window, _| window.viewport_size());
    let extra = inspector_width(vcx);
    vcx.simulate_resize(size(viewport.width + extra, viewport.height));
    vcx.run_until_parked();

    let mut scanner = Scanner::new();
    let mut hits: BTreeMap<(String, String), Hit> = BTreeMap::new();
    vcx.update(|window, cx| {
        window.toggle_inspector(cx);
        window.draw(cx).clear(cx);
        let (w, h) = (viewport.width.as_f32(), viewport.height.as_f32());
        let mut y = STEP / 2.;
        while y < h {
            let mut x = STEP / 2.;
            while x < w {
                let at = point(px(x), px(y));
                let stack = scanner.stack(at, window, cx);
                let owner = stack
                    .last()
                    .copied()
                    .filter(|i| scanner.known[*i].cursor.is_some());
                // Named after the topmost element under the mouse: a wrapper without an
                // id of its own (gpui-component's Switch) would carry its container's name.
                let named = stack.iter().copied().find(|i| {
                    let b = scanner.known[*i].bounds.size;
                    b.width < viewport.width || b.height < viewport.height
                });
                let cursor = owner
                    .and_then(|i| scanner.known[i].cursor)
                    .unwrap_or(CursorStyle::Arrow);
                let (name, bounds) = match named {
                    Some(i) => (
                        clean(&scanner.known[i].id.path.global_id.to_string()),
                        scanner.known[i].bounds,
                    ),
                    None => ("<window>".to_owned(), Bounds::default()),
                };
                hits.entry((name.clone(), format!("{cursor:?}")))
                    .or_insert(Hit {
                        name,
                        cursor,
                        at,
                        bounds,
                    });
                x += STEP;
            }
            y += STEP;
        }
        window.toggle_inspector(cx);
        window.draw(cx).clear(cx);
    });
    vcx.simulate_resize(viewport);
    vcx.run_until_parked();
    hits.into_values().collect()
}

/// The cursor an element of a given kind must show.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Expect {
    /// A click target.
    Pointer,
    /// Text input: the I-beam.
    Text,
    /// A drag or resize handle with its own cursor.
    Exactly(CursorStyle),
    /// Not clickable (backgrounds, scroll areas, gaps, padding): anything but the hand.
    NotPointer,
}

/// What `hit` must show. Click targets are the default; everything else is listed here.
fn rule(hit: &Hit) -> Expect {
    match hit.kind() {
        // gpui-component's text area inside an input.
        "input-state" => Expect::Text,
        // An input's frame padding and its trailing hint ("⌘F").
        "input" | "suffix" => Expect::NotPointer,
        "resizable-handle" => Expect::Exactly(CursorStyle::ResizeColumn),
        // Field reorder handle (drag, not click).
        "grip" => Expect::Exactly(CursorStyle::OpenHand),
        // Window, column and section backgrounds; vault-root and backup-window also hold
        // the title-bar drag band, which keeps the arrow.
        "<window>" | "root" | "vault-root" | "backup-window" | "main-columns"
        | "resizable-panel" | "sidebar-slot" | "sidebar-slide" | "list-header-slide"
        | "list-slot" | "detail-slot" | "detail" | "dialog-instance" | "dialog" | "surface"
        | "dialog-title" => Expect::NotPointer,
        // Scroll containers and lists (the gaps between rows).
        "sidebar-sections"
        | "item-list"
        | "detail-scroll"
        | "detail-tags"
        | "editor-scroll"
        | "backups"
        | "backup-list"
        | "backup-detail"
        | "icon-grid"
        | "sync-banners-scroll" => Expect::NotPointer,
        // A backups-list row vault-sync could not validate (L-04): a tooltip, no click.
        "backup-unknown" => Expect::NotPointer,
        // Editor row and section backgrounds (drop targets, not click targets) and the
        // TOTP hint line.
        "edit-row" | "edit-tags" | "edit-tag-chips" | "attachments-edit" | "totp-hint" => {
            Expect::NotPointer
        }
        // A rendered note (gpui-component's TextView): selectable text, not a click
        // target. Its links are named `note-link-…` and must show the pointer.
        "notes" | "backup-notes" | "text-view-scroll" => Expect::NotPointer,
        // Padding and gaps inside tab bars (`tabs`), our segmented control's track
        // (`ui::segmented`), popovers and menus.
        "tabs" | "tabs-inner" | "segmented" | "content" | "items" | "popup-menu" => {
            Expect::NotPointer
        }
        _ => Expect::Pointer,
    }
}

/// What one screen state must show beyond the general rule.
struct Case<'a> {
    label: &'a str,
    /// Click targets that must be on screen with the pointer (matched by `Hit::matches`).
    targets: &'a [&'a str],
    /// Controls disabled in this state: on screen, without the pointer.
    disabled: &'a [&'a str],
}

/// Failures for one scan: every element that breaks its rule, by name.
fn check(case: &Case, hits: &[Hit]) -> Vec<String> {
    let mut failures = Vec::new();
    let at = |h: &Hit| format!("({:.0}, {:.0})", h.at.x.as_f32(), h.at.y.as_f32());
    for h in hits {
        let disabled = case.disabled.iter().any(|d| h.matches(d));
        let expect = if disabled {
            Expect::NotPointer
        } else {
            rule(h)
        };
        let ok = match expect {
            Expect::Pointer => h.cursor == CursorStyle::PointingHand,
            Expect::Text => h.cursor == CursorStyle::IBeam,
            Expect::Exactly(c) => h.cursor == c,
            Expect::NotPointer => h.cursor != CursorStyle::PointingHand,
        };
        if !ok {
            failures.push(format!(
                "[{}] {} shows {:?} at {} (element {:.0}x{:.0}), expected {:?}",
                case.label,
                h.name,
                h.cursor,
                at(h),
                h.bounds.size.width.as_f32(),
                h.bounds.size.height.as_f32(),
                expect
            ));
        }
    }
    for t in case.targets {
        if !hits
            .iter()
            .any(|h| h.matches(t) && h.cursor == CursorStyle::PointingHand)
        {
            failures.push(format!(
                "[{}] no {t} with the pointer on screen",
                case.label
            ));
        }
    }
    for d in case.disabled {
        if !hits.iter().any(|h| h.matches(d)) {
            failures.push(format!("[{}] disabled {d} not on screen", case.label));
        }
    }
    failures
}

/// Scans, checks against `case` and the general rule, and panics listing every failure.
/// Returns the hits for follow-up clicks.
fn audit(case: Case, vcx: &mut VisualTestContext) -> Vec<Hit> {
    let hits = scan(vcx);
    let failures = check(&case, &hits);
    let pointers = hits
        .iter()
        .filter(|h| h.cursor == CursorStyle::PointingHand);
    eprintln!(
        "cursor audit [{}]: {} elements, {} with the pointer",
        case.label,
        hits.len(),
        pointers.count()
    );
    if !failures.is_empty() {
        // Everything the scan saw, to tell a missing pointer from a renamed element.
        for h in &hits {
            eprintln!(
                "  {:?} {} at ({:.0}, {:.0})",
                h.cursor,
                h.name,
                h.at.x.as_f32(),
                h.at.y.as_f32()
            );
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    hits
}

#[cfg(test)]
#[path = "cursor_audit_tests.rs"]
mod tests;

/// The audit over every screen, one test per state so they run in parallel.
#[cfg(test)]
#[path = "cursor_audit_screens.rs"]
mod screens;
