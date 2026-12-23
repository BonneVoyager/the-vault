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

Package 4f (2026-12-23, tests moved off formats 1-4):
- At 5 `insert`/`try_insert` of an id the vault holds is REFUSED (`insert` panics): change a stored item in tests with `v.update(id, now, |it| ..)` (history pushed there gets fresh ids, stamps clamp). A history at 5 keeps the order of its ids: "swap two same-stamp entries" scenarios cannot be built; use an added entry to change `history_rev`.
- Derived-id history (upgraded vaults): open `vault-core/tests/fixtures/v5-twin-base.vault` (pw "correct horse battery staple"; "Shared login" has 2 password + 1 pin derived entries, legacy `removed_history`). Deleting a derived entry writes TWO `removed_history_ids` (its id + field-form id, `lineage::deletion_marks`); a random-id entry writes one. `HistoryRemoval::of` gives `Entry(rev)` for derived ids, so the by-stamp path is not needed at 5. Item windows have no editor (no history delete there).
- `two_macs_at_5` / `this_mac_later_at_5` in `state/format5_sync_tests.rs`; Change Password/Re-calibrate/Rotate Key `Op` loop at 5 in child mod `state/ops5_tests.rs`.
- Package 5 (2026-12-23) deleted every at-4 helper (`at_4`, `synced_at_4`, `open_items_at_4`, `setup_at_4`, `two_macs`, `this_mac_later`, V4_EMPTY) and `upgrade_tests.rs` / `upgrade_first_tests.rs`; the format-label tests live in `state/format_label_tests.rs`. `V4_PW` stays = password of the v5 twins. No test reaches `HistoryRemoval::Stamp` any more. See [[pre5-removal-app-strict-runs]].
