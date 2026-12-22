---
name: format5-sync-app-testing
description: Recipes for driving vault-sync's format 5 key-mismatch/upgrade paths through AppState in tests (v4 session without app upgrade, delivery, conflict copy while locked, foreign root after re-unlock, keep toasts, raw refusal dups, real enclave enrolment, current-value entry via merge, lock-notice paths)
metadata:
  type: project
---

Verified 2026-12-22 (package 6 slice B, `state/format5_sync_tests.rs`):

- A session still at format 4 in the app: open the v4 fixture (`vault-core/tests/fixtures/v4-empty.vault`, pw "correct horse battery staple") with vault-sync directly, `unlock` there (no app upgrade), then `s.set_local_dir(..); s.install(v, false); s.unlocked();`. The app's own upgrade only runs inside `AppState::unlock`.
- Mac B = a second package; "deliver" its vault.bin over A's via tmp + rename, then tick-loop (`s.tick(0.0, cx)`) until `s.sync.key_mismatch`. Re-entry: `resolve_key_mismatch` + `run_until_parked` + one tick (events queued while `Busy::Reverifying` holds the vault).
- A conflict copy (`<pkg>/vault 2.bin`) planted while LOCKED is not seen by a single tick (watcher latency): call `vault.simulate_signal_overflow_for_tests(); while vault.poll() > 0 {}` (vault-app dev-dep has vault-sync `test-support`).
- After a lock during a C1-shaped mismatch, unlocking with the file's password gives a LOWER key epoch than this Mac's entries: `claim` is Foreign, backups root = `backups/other`, so the Unsaved copy (owner folder) is listed only after `request_use_this_vault` → `confirm_use_old_file` → `use_this_vault(pw)` (no guard wait needed in tests).
- `Toast { keep: true, .. }` makes later ordinary toasts append instead of replace (used for the upgrade toast and the key-from-copy notice).
- vault-sync's `adopt_reverified` emits `SyncEvent::Error(e.to_string())` beside the returned `StaleKeyEpoch`: the app must filter/reword it (`said_by_the_prompt`, `plain_refusals` in state/sync.rs) or the raw "format versions" text toasts. Toast text is cut (TOAST_DETAIL_MAX); assert full text on `sync_status`.


Added 2026-12-22 (package 6 fix batch, same file plus `history5_tests.rs`):

- Real Touch ID enrolment for W1/W2 tests: `v.edit(|v| v.add_enclave_slot(&SecretVec::new(vec![7;32]), now()))` + save (at 5, after any rotation: rotation/upgrade drop enclave slots), then point `app_on`'s policy at it (`settings.touch_id[id].value.slot_id = slot`, fake `enrolled.insert(id,(slot,kek))`; `recheck_touch_slot()` false = valid). Usability of a stale credential: fresh `SyncedVault::open` + `unlock_with_kek(slot,&kek)`.
- A current-value history entry at 5 only arises from a merge (upgrade never makes one: "v"/"h" derivation forms differ): set_field v1→v2 here, a peer opened before renames the field later and saves, ours `edit(|_|())`+save merges; the merge ALSO records v2 as a past entry (history = [v2, v1-current]). Helpers `changed_once` / `peer_renames_holding_v1` in history5_tests.
- Lock notice is computed in `report_lock` from `VaultLock.keys` (session vs `SyncedVault::disk_key_epoch()`, dirty) — a lock while a task holds the vault is judged when the task's Locked arm locks. A no-mismatch lock that still snapshots: delete vault.bin then lock (primary missing).
- A file holding the LATER key unlocks as this vault's (no foreign strip), Unsaved copy listed and `copy_backup_item` works; this Mac's later key + its own different password: card unlock fails → `open_unlock_restore` lists the Unsaved copy → Replaced; same password: no in-app path keeps the later key.

**Why:** these took several failed runs to discover. **How to apply:** reuse for any later app test of merge-across-versions, Touch ID follow-up or Unsaved-copy listing. Related: [[format5-history-testing]], [[touch-seal-testing]].

Added 2026-12-22 (lock-notice fix batch):

- Lock notice kind persists in `Settings::lock_notices` (`Tagged<LockNoticeMark>`); `Tagged` FLATTENS its value, so a bare enum cannot be the value (wrap it in a struct). Loaded in `install`, cleared via `set_lock_notice(None)` in `unlocked()` and restore `Replaced`. Relaunch test recipe: `set_settings_dir_for_tests(support)` before the lock, drop the state, new `AppState` with `settings = persist::load_settings_from(support)` + same dir/local dir, `open_vault(pkg)`.
- Re-calibrate in tests: `edit(|v| v.change_password(&pw(), &pw(), KdfParams::for_tests(), now()))` (same password, new slot ids: mismatch is then not `KeyRotatedOnDisk`).
- The `Merged` event arm runs the upgrade follow-up when `sync.mismatch_from` is still set (watcher cleared a mismatch after a halfway upgrade).

Added 2026-12-22 (key-offer prompt, review W-b "ask instead", L-64):

- A plain password unlock no longer takes a copy's key: it OFFERS it (`SyncedVault::key_offers`). Helper `offered_copy` in format5_sync_tests (child mod `key_offer_tests.rs` uses its private helpers via `#[path] mod` inside it); `key_from_a_copy` = offered + `AppState::accept_key_offers(pw)` + run_until_parked.
- A copy seen by the WATCHER while unlocked is never offered (reported unmergeable); offers only come from a password unlock / restore from locked. So "new offer while unlocked" can only be tested via `handle_sync_event(KeyOfferedByConflictCopy(p))`.
- `Busy::Unlocking`/`TouchUnlocking` are in `holds_unlocked_vault`: events of an unlock wait for its finish. Real-hold test: `s.unlock_hold = MIN_UNLOCK_HOLD` before `unlock`, run_until_parked (busy still Unlocking), tick, `sync_events.len() > 0`, then `advance_clock(MIN_UNLOCK_HOLD)`. No existing test depended on the old draining.
- Locked-outcome cleanup for a task that changed the key: do it in the finish before `lock_vault` (the queued event is later read while locked = no-op); `hold_for_unlock(toast)` shows the notice at the next unlock.
