---
name: format5-history-testing
description: How vault-app keys/deletes password history at format 5 (HistoryRemoval, HistoryKey.entry tag) and how to build equal-stamp and current-value history entries in tests through public APIs
metadata:
  type: project
---

Format 5 history in vault-app (package 6 slice A, 2026-12-21):
- Staged removals are `state::HistoryRemoval { Entry(Rev), Stamp(Millis) }` (`of(h)` picks by `h.rev`); Save pre-checks against the stored item (`names && !is_current_value`) so gone/current entries are skipped, never an error string match. Stamp path kept below 5; a Stamp staged before a mid-edit upgrade deletes by rev.
- `HistoryKey.entry: Option<u64>` = keyed SipHash of the Rev (per-process key), `nth = 0` at 5. Struct literals in tests need `entry: None` (falls back to rank lookup).
- `detail::history_by_row(&Item)` hides current-value entries for main detail, item windows AND backup viewer (one shared renderer); editor filters via `EditBuffer::is_current_value` (asks `original`).

Test recipes (public API only):
- Equal stamps at 5, two fields: `v.update(id, 20, |it| change both password values)` (settle_fields records both at stamp 20). `set_field` never shares a stamp (advances past existing ones). At 4 `update` records no history: insert an item carrying the entries.
- Equal stamps one field at 5: `try_insert` an item with carried history; stamps clamp, order among ties is random (assert by value sets, not positions).
- Current-value entry: save; peer `SyncedVault::open`+unlock renames the field at a LATER stamp; we `set_field` new value at an earlier stamp and `save()` (pre-write merge) -> field keeps old value+rev, our record of it is current. Merge also adds the loser value as an entry.
- `SyncedVault::unlock` of the v4-empty fixture stays at 4 (only the app's password unlock upgrades).
- After a vault edit in a visual test call `cx.notify()` besides `vault_changed()` or the detail keeps the old frame. See [[gpui-api-facts]].
