---
name: vault-app-change-gates
description: vault-app has no tracing dep (use log::warn!); EditBuffer::rev bumped by edit_buffer_mut + 3 direct &mut self.mode sites; editor notice refresh gated on (item, rev, content_version)
metadata:
  type: project
---

- vault-app logs with `log` (+ env_logger), NOT `tracing`; a brief asking for a "tracing warning" means `log::warn!` unless a dep is approved (no new deps rule). Verified 2026-12-12.
- `EditBuffer::rev()` (state/edit.rs, 2026-12-12, I-41): process-wide unique, fresh at `EditBuffer::new` and on `touch()`. `AppState::edit_buffer_mut()` touches on every call; the only other mutable paths are direct `&mut self.mode` matches in state/sync.rs (mark_remote), state/generator.rs (use_generated), state/qr.rs (TOTP fill) — each calls `b.touch()`. A new `&mut self.mode` site must touch too, or the editor's notices go stale.
- The editor's `IssueCache::update` (screens/main/editor.rs) skips `refresh_rows` while `(item id, rev, content_version)` is unchanged and only rescores its `waiting` row keys (lookups). Test counter `NOTICE_REFRESHES`; test `notice_refresh_skips_frames_with_no_change`.
- Anything mutating the buffer every frame (e.g. an unconditional `edit_buffer_mut()` in render) would silently defeat the gate; that test catches it.

**Why:** security review 2026-12-11 I-41 / M-09 follow-up: per-frame O(rows + value bytes) for 10,000-row editors.
**How to apply:** when adding edit-buffer mutation paths or editor per-frame work, keep the gate intact. Related: [[render-cost-caches]].

- Settings rows: `section()` (screens/settings.rs) puts `settings-row <section> <ix>` on every row, so a selector added on the row element itself is overwritten (last wins); measure rows by that selector. Vault package row = `settings-row sync 0`. Verified 2026-12-12.
- Sync events can't be peeked (crossbeam `Receiver`): to act on a queued event before a user action (Enable Touch ID, key-offer "Not now"), call `poll_sync(cx)` first; it is a no-op while `busy.holds_unlocked_vault()` (vault inside a task). Pattern used for L-65 and the Not-now race, 2026-12-22.
- `cx.open_url` (gpui-pre-macos 0.3.10 platform.rs:802) logs the WHOLE url at error level when NSURL is nil: everything opened goes through `text::browser_url`, which validates by hand (`url` crate is in the tree only via gpui, not re-exported, not a direct dep). Item window / backup viewer refuse silently; main window toasts "Can't open this link".
- Display sanitising (L-68): titles + text values via `text::item_title` / `sanitize_label` (keeps ZWNJ/ZWJ), URL values via `sanitize_line`; list/search/backup rows go through `listing::row_text`. Display only.
- Per-input editor limits: `EditBuffer::limited_tag` is `Option<&'static str>` (the message), drawn by `limit_note_saying`; the tag cap (`capped_tag`, MAX_TAG_LEN after trim/# strip) layers on the 1 MiB `capped`. Existing long tags are never cut.
