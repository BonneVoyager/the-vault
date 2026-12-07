---
name: render-cost-caches
description: Per-field-version render caches (TOTP, notes) live as thread-locals in state/session.rs, cleared in clear_session; why not in screens; measured plain-text render cost; selectable plain text via gpui_base::SelectableText
metadata:
  type: project
---

Since scan 2026-12-05 wave A (2026-12-06), views derive per-field data through
thread-local caches in `state/session.rs` (`field_cache`: `cached_totp`, `cached_note`),
keyed by (item id, field id, field modified_at, value len), emptied in `clear_session`.

**Why:** `ReadDetail` renders with `&App` (no `&mut AppState`), so an `AppState` field
would need a RefCell; and `screens::main` is a private module, so `state` cannot call
into `screens::main::notes` (E0603). Keeping the cache in session.rs and passing the
`prepare` fn pointer from notes.rs avoids touching `screens/mod.rs`.

**How to apply:** new per-field render caches go in `field_cache` too (generic
`Cache<V>`); never cache while `s.locked`; tests count work via the `#[cfg(test)]`
counters in `field_cache_test` — measure `before` BEFORE `open_items`, since unlock
auto-selects and renders the first item.

Measured (headless test platform, debug build): a plain text child of N MiB costs
~12 ms per MiB per redraw (32 MiB: 390 ms). Fix in place: plain notes show at most
256 KiB (`notes::plain_window`), cached as the slice only -> 32 MiB redraw ~3 ms.

Selectable plain text: `gpui_base::SelectableText::new(id, text)` (gpui-base 0.8.1,
already a direct vault-app dependency; not re-exported by gpui-component). Works with no
setup: gpui_base `Root` already renders `TextSelectionLayer`, and
`gpui_component::init` calls `gpui_base::init`. See [[gpui_perf_and_test_timing]].

Formatted notes (`TextView::markdown`, gpui-component 0.8.1, measured 2026-12-06): parse
runs once per text (gpui-base keeps state by element id and reparses only when the parser
shape changes), so per-frame cost is layout. Bisect (release, headless): raw TextView ==
block parser == link plugin == our full view for lists/tables/paragraphs; cost grows
faster than linearly with blocks (table 500 rows 9.4 ms, 700 13.3; one 32 KiB paragraph
with 300 links 11.6 ms). Our Inline plugin adds ~1 ms per KiB of links (one element per
link). Caps: 24 KiB plus a weighted layout-cost budget (`notes::cost`, tenths: list item 3+paragraph 2, table row 9, inline element 10, budget 4000) counted on the parsed tree via a direct `markdown = "=1.0.0"` dep (gpui-base exposes `markdown_ast` types but not its parser; its options = GFM + math_text + math_flow, `MarkdownExtensions::parse_options`). Parse 2-14 ms release once per note version. Earlier debug
numbers through the whole detail were inflated by machine load; measure in release and
re-run before trusting a superlinear-in-our-code claim.

Background note parse (review 3 of finding 17, owner option B): `prepare` on the main thread
does only size check, CR normalisation, rewrite, pre-scan; small safe notes (2 KiB, 32
lines, depth 4...) parse at once; others are `PreparedNote::Pending` while
`state/session.rs` `note_parser` runs ONE parse at a time on the background executor.
Works from a render with only `&App`: `App::spawn(&self, async |cx| ...)` takes &self;
inside, `cx.background_executor().spawn(..).await` then `cx.update(|cx| cx.refresh_windows())`
redraws every window (detail, item windows, backup viewer). In tests the background task
runs on the test thread at `run_until_parked`, so thread-local fakes (parse time) apply.
The markdown parser treats only `\n`, `\r\n`, lone `\r` as line endings.


History revisions (finding 43, round 2, 2026-12-07): an address-keyed cache (Vec ptr,
len) was REJECTED as unsound — macOS malloc reuses a freed block of the same size, so a
dead history's entry is served for the next one. Sound pattern: hash fresh at use
(`find`); views read a revision stored beside the item, keyed by
`AppState::history_gen()` = (counter bumped in vault_changed BEFORE the frozen return,
in take_vault and clear_session; frozen flag). Item windows / backup windows store their
own. Never key caches on addresses.
Round 3: main-thread `SyncedVault::save()` / `backup_now()` / `poll()` can merge in memory
before any `Merged` event is handled; `autosave_finished`, `backup_now` and `poll_sync`
(drained > 0) bump `history_gen` too. Any new main-thread call that can merge needs one.
