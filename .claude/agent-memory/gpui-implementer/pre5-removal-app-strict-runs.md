---
name: pre5-removal-app-strict-runs
description: How to run vault-app's suite in "strict mode" (every pre-5 vault-core path panics) and how to find app code no test reaches, in a scratch copy, fast
metadata:
  type: project
---

Removal of formats 1 to 4, package 5 (app tests, 2026-12-23). Verified recipe:
- Scratch copy: `rsync -a --exclude target --exclude .git --exclude qa/spec-checks/tmp` (other agents' test temp dirs vanish mid-copy and fail rsync). Instrument with chat-scratch `f5-keep/pkg5a/tools/instrument-after.py` (the review's script minus the deleted `create_four` anchor); copied to `f5-keep/pkg5c/tools/instrument.py`.
- Run with nextest, NOT cargo test: a panic inside a gpui background task aborts the whole test binary (no catch_unwind), nextest isolates it per process. Profile in the copy's `.config/nextest.toml`: `slow-timeout = { period = "60s", terminate-after = 3 }`. Strict run of all ~1,150 app tests takes ~45-80 s (cargo test in the repo: ~290 s, 8.5 min wall under load). First build of a copy ~4 min; later copies share `CARGO_TARGET_DIR=<first copy>/target` (only workspace crates rebuild).
- App code no test reaches: `f5-keep/pkg5c/tools/trace_app.py` adds `crate::trace_hit("tag")` (writes `$APP_TRACE/<tag>`) at the upgrade / two-password / by-stamp branches; run the suite once before and once after a deletion and diff the tag lists. No llvm-cov installed; do not add it.
- `tools/rmfn.py <file> <fn>...` deletes whole fns with docs/attrs (regex `\b`, so `two_macs` does not hit `two_macs_at_5`).
- Removing the below-5 arm of a closure that `return`ed a typed `Result` can leave `Ok(id)` uninferable (E0282): annotate `Ok::<_, vault_core::VaultError>(id)`.
- The 2 GAP tests of package 5 were replaced at 5 (2026-12-23): state_tests `rolled_back_file_is_judged_as_the_unlock_opened_it` and format_label_tests `replaced_restore_from_the_unlock_card_rereads_the_label`. Only flip tests remain on old fixtures; see [[format5-history-testing]].
- "Judged as opened" at 5: the rollback must be in the header's SLOTS only (another Mac's enclave slot undone). Then the stale Touch ID clean-up's `remove_slot` + save stamps `slots_modified_at` now, so the rewritten copy passes the anchor; a rollback of items stays below the anchor either way and proves nothing. Set `entry.value.stale = true` (not MAC-covered). Assert `!seen.is_newer_than(&rewritten)` as the precondition.
- Replaced restore re-read (`unlock_restore.rs` final `refresh_format`): observable only in the `Locked` branch; the `Fresh` branch re-reads anyway through `restored()` → `lock()`.
