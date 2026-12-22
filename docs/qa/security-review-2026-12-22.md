# The Vault: security review (format 5 and a wider scan)

| | |
|---|---|
| **Date** | 2026-12-22 |
| **Commit reviewed** | `224b674` (branch `main`). The working tree differed from it only in `PROGRESS.md`. Line numbers are this commit's |
| **Previous reviews** | `docs/qa/security-review-2026-12-11.md` (commit `c259919`, ids up to M-10, L-63, I-42); the in-loop reviews of the format 5 packages, recorded in `PROGRESS.md` under their own labels (W-a, W-b, C1, N1 to N3, W1 to W3); `docs/qa/bug-hunt-2026-12-22.md`. Since `c259919`: 14 commits |
| **Scope** | Format 5 as built (vault-core, vault-sync, vault-app, vault-cli), and a wider read of all five crates, the scripts and the dependency policy. Not a line-by-line review of the whole tree: section 10 says what was not read |
| **Method** | The lead reviewer read the format 5 core and vault-sync's key handling. Four parallel read-only tracks covered the rest, each told to check `docs/qa/`, the specs and the format 5 design before reporting, so that accepted limits are not reported again. Probes were built outside the repository. The lead reviewer re-read the cited code of every finding below |
| **Prepared by** | Claude Code (AI review). This is not an independent professional audit and does not replace one |
| **Finding ids** | Continue the earlier numbering: M-11 and M-12, L-64 to L-70, I-43 to I-46 |

## 1. Verdict

**No way was found for someone without the vault key to read secrets or forge vault content, in format 5 or elsewhere.** No Critical or High finding.

| Severity | New | Nature |
|---|---|---|
| Critical | 0 | |
| High | 0 | |
| Medium | 2 | One availability (a password unlock stretched to about 85 s by planted files). One loss of unsaved edits, with no attacker, in a path only a session below format 5 reaches |
| Low | 7 | A key-change notice that can be lost; one incomplete earlier fix (L-57); a partial lock path; unbounded bookkeeping; three display and logging gaps |
| Informational | 4 | Build and dependency notes, one limit stated only in code, leads that were not confirmed |

Five of the nine Medium and Low findings are in code added for format 5 (M-11, M-12, L-64, L-66, L-70). Three of those (M-12, L-66, L-70) are in the "upgrade first" fix of 2026-12-22 (review W3), which had no review of its own.

### The five things to do first

1. **M-11: bound the KDF cost of a conflicted copy before the typed password is tried on it.** Eight planted copies at the accepted maximum turn one password unlock into about 85 seconds at 1 GiB of memory, and changing one byte per copy brings the cost back at the next unlock.
2. **M-12: do not drop a dirty session when an upgrade-first Security operation fails to save.** Change Password, Re-calibrate and Rotate Key on a session below format 5 replace the vault handle with a fresh one from disk; unsaved edits go with the old handle and no Unsaved edits copy is written.
3. **L-64: make the "vault key was updated from another copy" notice reliable.** The event is handled only while unlocked, and the one-second tick can consume it while the unlock that raised it is still finishing.
4. **L-65: give the lock's save the header check the ordinary save has.** One sequence still seals the Touch ID policy entry over a header this Mac never proved (the L-57 class).
5. **L-66: send the failed re-open of the upgrade-first path through `lock()`.** Its own branch leaves the copied secret on the pasteboard and Settings open over the unlock screen.

### A decision for the owner

Review W-b of format 5 package 5 recorded that a conflicted copy opened with the typed password can hand the session its vault key, and that a holder of a pre-rotation key could use this when the password was kept across the rotation. The remedy chosen was a notice. L-64 shows the notice is not reliable, and its text ("This vault's key was updated from another copy of it.") does not ask the user anything. Consider treating a copy whose header would win like a re-keyed main file: do not adopt its key during the unlock, and ask for the password in the existing `KeyRotatedOnDisk` prompt instead.

### What has not been verified

- **The GUI was not driven.** Every `vault-app` finding is from code or from probe tests run in a scratch copy of the workspace.
- **Touch ID, the Keychain and the Secure Enclave on hardware**, and any signed build.
- **A real iCloud or Dropbox folder.**
- **The full test suites, the lints and the fuzz targets were not run.** Section 3 lists what was.
- **L-64 was not run.** Two independent readings agree on every step.

## 2. Scope and method

### What changed since the previous review

Fourteen commits: the last fixes of the 2026-12-11 review, the format 5 design, format 5 packages 1 to 7, the bug hunt of 2026-12-22 with its two fixes, and four UI fixes. The largest pieces are `vault/lineage.rs` and `vault/merge/five.rs` in vault-core, the cross-version merge helper and the password path for conflicted copies in vault-sync (`synced/reconcile.rs`), and in the app the history rows keyed by value id, the two-password prompt, the lock notices and the upgrade-first path.

The severity scale is that of the 2026-11-26 report:

| Level | Meaning |
|---|---|
| Critical | An in-scope attacker without the key reads secrets or forges content |
| High | A stated protection fails with realistic prerequisites and exposes secrets, or the whole vault is lost without recovery |
| Medium | A stated guarantee or control is broken or bypassable by an in-scope attacker, with integrity or availability impact or extra preconditions |
| Low | Hardening gap, limited impact, or needs a position the threat model excludes |
| Informational | Design limit, assurance gap or documentation issue |

### Review tracks

| Track | Covered | Reproductions |
|---|---|---|
| Lead reviewer | vault-core: `vault/lineage.rs`, `vault/merge/five.rs`, the version 5 codec in `format.rs`, `Rev` in `item.rs`, unlock, `upgrade_format`, `enter_version` and header adoption in `vault.rs`, `crypto.rs`, the head of `vault/restore.rs`. vault-sync: `synced/reconcile.rs` in full, the unlock path of `synced.rs`, the restore changes. The uses of value ids outside core | A timing probe of Argon2id at the accepted maximum (A.1); three ledger checks of the CLI sync fix (section 3) |
| vault-macos and Touch ID | All of `crates/vault-macos/src`; the app's `state/touch_id.rs`, `state/touch_seal.rs`, `biometric.rs`, `state/local.rs`, `state/locking.rs` and the non-test part of `persist.rs`; the Touch ID cleanup paths at format 5 | One probe against vault-sync (A.4) |
| vault-sync file handling | All of `crates/vault-sync/src` for symlinks, modes, names, deletion and pruning, resource bounds, atomic write, restore and blob copying | Two probes against vault-sync (A.2, A.5) |
| App session layer | Lock, unlock, auto-lock, background tasks, key-change events, the two-password prompt, the lock notices, the upgrade-first path, the Security and rotation operations | Two probe tests in a scratch copy of the workspace (A.3) |
| Content, CLI, scripts, dependencies | Import and export, attachments, plaintext temps, QR and icon decoding, URL opening, the history UI, vault-core's importers, generator and TOTP, `vault-cli`, `scripts/`, the manifests and `deny.toml` | Swift probes of `NSURL` parsing; `cargo deny` and `cargo audit` |

Each finding is marked **Reproduced** (run, with the output stated), **Traced** (followed in code, not run) or **Plausible** (needs a runtime or hardware check). The lead reviewer re-read the cited code of every finding and did not re-run the tracks' probes.

## 3. Checks run

| Check | Result |
|---|---|
| `cargo deny check` (root) | advisories, bans, licenses, sources all ok; warnings are duplicate versions only |
| `cargo audit` (root) | No vulnerability. 9 allowed "unmaintained" warnings: `chrono`, `instant`, `paste`, `rustls-pemfile`, `rustybuzz`, `ttf-parser`, `zbus_names`, `zvariant`, `zvariant_derive` |
| `cargo audit` (`qa/spec-checks`) | No vulnerability. 1 allowed warning (`chrono` unmaintained) |
| `cargo build -p vault-cli`, then `cd qa/spec-checks && cargo test --test hunt_1222 -- h22_s15 h22_s05 h22_s09` | 3 passed. `h22_s15` is the check that failed before the bug hunt's L1 fix |
| `unsafe` | Only in `vault-macos`; every block read by the Touch ID track, each with a `SAFETY` comment that holds |
| Not run | `cargo fmt`, `cargo clippy`, the workspace test suites, the rest of the ledger, the fuzz targets |
| Repository after the scan | Unmodified apart from this report. `PROGRESS.md` gained unstaged changes during the scan; they were written by another session, not by this review |

### The unreviewed fixes of 2026-12-22

| Fix | Result |
|---|---|
| W3, password operations upgrade a format 4 vault first | Read and probed: M-12, L-66, L-70 |
| W1 and W2, the lock notice for the later key and its persistence per vault id | Read by the session track: nothing found. A writer of `settings.json` can add or remove one of four fixed texts; no gain was found (I-46) |
| L1, `vault sync` watches before it unlocks | Read by the lead and the content track; the three ledger checks pass. A copy seen while locked is queued, not reported as unreadable, so polling before the unlock loses nothing |
| The four UI fixes of `224b674` | Read in passing only (`settings.rs` diff, the toast timing). Not reviewed for behaviour |

## 4. New findings summary

| ID | Severity | Status | Crate | Title |
|---|---|---|---|---|
| M-11 | Medium (availability) | Reproduced by two independent probes | vault-sync | A password unlock runs Argon2 at each conflicted copy's own, unauthenticated cost, up to eight times |
| M-12 | Medium | Reproduced in a scratch copy; lead: read | vault-app | A failed save in an upgrade-first Security operation drops the session's unsaved edits |
| L-64 | Low | Traced by two independent readings; not run | vault-app | The notice for a vault key taken from a conflicted copy is lost when the tick runs during the unlock |
| L-65 | Low | vault-sync half Reproduced; app half Traced | vault-app | The lock's save seals a deferred Touch ID proof without the header check of L-57 |
| L-66 | Low | Reproduced in a scratch copy; lead: read | vault-app | A failed re-open in the upgrade-first path locks through its own partial path |
| L-67 | Low | Reproduced | vault-sync, vault-app | Per-sibling bookkeeping has no cap, and every planted foreign vault raises its own toast |
| L-68 | Low | Traced; the on-screen effect not checked | vault-app | URL values, item titles and note-link tooltips are drawn with bidi and invisible characters |
| L-69 | Low | Parsing Reproduced; the log path read | vault-app | A URL that macOS cannot parse is written whole to stderr, and the click does nothing |
| L-70 | Low | Reproduced in a scratch copy | vault-app | The Security form's inline error shows raw error text with absolute paths |
| I-43 | Informational | Tool output | dependencies | gpui enables every `image` decoder in the app binary |
| I-44 | Informational | Tool output | dependencies | Second copies of `sha2` and `chacha20`, and `proptest` as a normal dependency, come in through gpui |
| I-45 | Informational | Read | vault-macos | The CFData copies of the Touch ID KEK are released unwiped; stated in code, not in `docs/qa` |
| I-46 | Informational | Read | several | Leads that were not confirmed |

## 5. Medium findings

### M-11. A password unlock runs Argon2 at each conflicted copy's own, unauthenticated cost, up to eight times

- **Where:** `crates/vault-sync/src/synced/reconcile.rs:900-923` (`open_conflict` calls `theirs.unlock(password)` on a copy the session key does not open), `:1238-1271` (`after_unlock` takes up to `CANDIDATES_PER_POLL` = 8 copies with the password), `:1304-1318` (`retry_unmergeable`, 8 more after a key-mismatch re-entry). `crates/vault-sync/src/synced.rs:896-904` queues every copy reported as unmergeable for the next unlock. The parser accepts `m_cost` up to 1 GiB and `t_cost` up to 16 (`crates/vault-core/src/kdf.rs:19`, `:26`).
- **What happens:** the copy is an unauthenticated file, so its KDF parameters are whatever its writer chose. The password just typed is run through Argon2id at those parameters before the slot unwrap can fail. Nothing compares them with the parameters of the vault file the password has just opened.
- **Who can do it:** anyone who can write next to the package. They need only the vault id, which is plaintext: any vault file with that id written into its header and the costs at the limit is a candidate, under a conflict name inside the package or as a sibling `*.vault`.
- **What it defeats:** the bounds of findings 19 and 21 (03 §2 "Backlog bounds") cap how many copies an unlock looks at, not what each costs. Review N3 of package 5 noted "one Argon2 run per unopenable copy" and added a memo (`password_failed`), with the spec assuming about a second per run (03 §6 step 2). The memo is keyed by the copy's bytes, holds 256 entries and lives in memory: a one-byte change per copy, or an app restart, brings the full cost back.
- **Measured, lead** (release build, `argon2` 0.5.3 with the crate's features, A.1):

  | Parameters | One derivation |
  |---|---|
  | 64 MiB, t = 3, p = 4 (the defaults) | 0.13 s |
  | 1 GiB, t = 1, p = 1 | 0.81 s |
  | 1 GiB, t = 16, p = 1 | 9.28 s |
  | 1 GiB, t = 16, p = 64 | 9.52 s |

- **Measured, sync track** (debug build, the real `SyncedVault`, A.2): a baseline password unlock took 4.6 ms with the test KDF; with 8 planted copies 83.4 s; with the same bytes again 22 ms (the memo works); after one byte was changed in each copy 90.7 s. Peak memory 1.09 GB.
- **Effect:** the app runs the unlock as a busy background task (`crates/vault-app/src/state.rs:1716-1731`), so the vault stays unusable for that long at each such unlock. Nothing is exposed. A Touch ID unlock is not affected (no password, no Argon2).
- **Fix:** try the password on a copy only when its costs are no higher than those of the vault file the password has just opened (compare `m_cost × t_cost`), and report the others as unmergeable without a derivation. A total time budget per unlock would bound what is left. Reusing the key derived at the unlock for a copy with an identical `kdf` block would remove the run altogether, at the price of a small vault-core API.

### M-12. A failed save in an upgrade-first Security operation drops the session's unsaved edits

- **Where:** `security_op` (`crates/vault-app/src/state/security.rs:387`) and the rotation (`state/rotation.rs:365-375`) call `upgrade_format_then` (`state.rs:2592-2623`). When its save fails, `upgrade_failed` (`state.rs:2627-2666`) opens the package again, unlocks it with the typed password and assigns `*vault = fresh` (`state.rs:2647`).
- **What happens:** the old `SyncedVault` is dropped there. It is not locked first, so `SyncedVault::lock`'s Unsaved edits copy is never written. Whatever the session held that was not on disk is gone. The user sees "Could not upgrade the vault format" and nothing about lost edits (`security.rs:552-555`).
- **Guarantee broken:** 03 §8, unsaved edits are preserved when possible. 01 §9 says "a failed save discards both, as at an unlock"; at an unlock there are no unsaved edits, and this path is now reachable from an unlocked session.
- **Preconditions:** a session below format 5, which today is a Mac that has used only Touch ID since updating; unsaved edits, which a save that keeps failing leaves (package lock timeout, a cloud wait, a save block, a key mismatch); and the operation's own save failing, usually for the same reason. No attacker is needed.
- **Reproduced by the session track** (scratch copy, A.3): Re-calibrate, Change Password and Rotate Key, each with one unsaved item and the next primary write made to fail. Afterwards the session was unlocked and clean and did not hold the item; a lock wrote no Unsaved edits copy; the only backup was the pre-write snapshot, without the item.
- **Variant, traced and not run:** Security operations are not refused while a key mismatch stands. The save then refuses with `KeyMismatch`, and the re-open takes the file's vault whole. That skips the merge `resolve_key_mismatch` would make (which keeps this Mac's edits), the stale-file check and `claim_local` (L-39).
- **Test gap:** `upgrade_first_tests.rs:305` (`a_failed_save_after_the_upgrade_step_discards_both`) covers a clean session only.
- **Fix:** save a dirty session before the upgrade step, or refuse the operation while the session is dirty, mismatched or failing to save; and `lock_vault` the old handle before replacing it, so its Unsaved edits copy is written. The planned removal of formats 1 to 4 removes the path.

## 6. Low findings

### L-64. The notice for a vault key taken from a conflicted copy is lost when the tick runs during the unlock

- **Where:**
  1. `AppState::unlock` moves the vault into `run_bg_timed(Busy::Unlocking, …)` (`crates/vault-app/src/state.rs:1716-1731`). `self.locked` stays true until the finish closure runs, which is after the work returns and after `start_unlock_finish`, at least `MIN_UNLOCK_FINISH` = 200 ms later (`state.rs:138`, `:1910-1925`, `:1958-1976`).
  2. On the unlock thread, vault-sync's `after_unlock` merges a copy opened with the password and emits `SyncEvent::KeyChangedByConflictCopy` when the session's `local_state_tag` changed (`crates/vault-sync/src/synced/reconcile.rs:985-992`).
  3. `AppState::tick` runs every second (`autolock.rs:18`) and always calls `poll_sync` (`state.rs:2310`). `poll_sync` leaves events queued only for `Busy::holds_unlocked_vault`, which does not list `Unlocking` or `TouchUnlocking` (`state.rs:242-257`, `state/sync.rs:617-641`). The vault is in the task, so nothing is polled, but the receiver is drained and each event is handled with `locked == true`.
  4. The arm for `KeyChangedByConflictCopy` does nothing while locked (`state/sync.rs:850-854`): no `key_taken_from_copy`, so no notice, no Keychain cleanup and no move of the local state.
  5. At the finish, `password_unlock_fresh` calls `claim_local(session, true)`. When this app run had unlocked the vault before and the copy's key epoch is higher, `claim` returns `Reclaim` (`state/local.rs:234-250`) and the stored entries are retagged for the new key without a word. On the first unlock after a launch there is no previous session, the entries are `Foreign`, and the foreign-vault strip shows, which fails closed.
- **What the user sees in the `Reclaim` case:** the "Touch ID slot gone" toast if Touch ID was set up, which says nothing about the key, and otherwise nothing. The stale Keychain item stays until the next stale cleanup; it opens nothing, because its slot is no longer in the header.
- **Control broken:** 03 §6 and 01 §2 rely on this event to make the key change visible, because a copy opened with the password "proves only that someone who knew this password once wrapped its key" (review W-b, 2026-12-21).
- **How often:** whenever a tick falls between the emit and the finish. Without Reduce Motion that window is at least about 200 ms of every such unlock, plus the rest of the work. Each further copy tried with the password adds a derivation to it, so with M-11's copies planted the loss is near certain.
- **Why the tests pass:** `unlock_hold` is zero under `cfg(test)` (`state.rs:1166-1170`), and `format5_sync_tests::a_key_change_event_while_locked_changes_nothing` pins the locked arm as intended behaviour, on the reasoning that the next unlock judges the key. It does not cover the unlock that is already running.
- **Fix:** add `Unlocking` and `TouchUnlocking` to `holds_unlocked_vault`, so the events wait for the finish. Or carry "key taken from a copy" in the unlock's result and act on it in `password_unlock_fresh` after `claim_local`. One test with the real hold and a tick between the work and the finish.

### L-65. The lock's save seals a deferred Touch ID proof without the header check of L-57

- **Where:** `lock_vault_now_or_in_background` takes `self.touch.seal_pending` and seals when `saved.is_ok() && !password_changed`, where `password_changed` looks only at the events of that save (`crates/vault-app/src/state/locking.rs:79-100`, applied at `:224-226`). It never reads `self.touch.pending_header`. The ordinary path does: `seal_pending()` seals only when the header in memory equals `pending_header` (`state/touch_seal.rs:440-457`), which is the L-57 fix.
- **What happens:**
  1. Change Password or Re-calibrate on this Mac. Its save's pre-write merge adopts another Mac's later-stamped password change and raises `PasswordChangedElsewhere`; then the write fails.
  2. `security.rs:557-565` sets `seal_pending` and, because the proof no longer holds, `pending_header = None`.
  3. The queued event is handled on the next tick and locks the app (`state/sync.rs:855-864`).
  4. The vault is dirty, so the lock's save runs with a fresh subscription. It succeeds and raises no new event. The condition at `locking.rs:94` is true and `Seal::proof` MACs the adopted header.
- **Effect:** the stored seal matches the other Mac's header. Only the unauthenticated `password_changed` mark in `settings.json` still asks for the new password, which is the state L-57 set out to end. No secret is exposed, and the enrolled finger is still needed.
- **Reproduced, vault-sync half** (Touch ID track, A.4): after the failed save the session holds the other Mac's password slots and is dirty; the next save returns `Ok` and raises no event; the file on disk opens only with the other Mac's password. The app half is from reading the lines above. The existing test `pending_seal_is_dropped_when_the_save_adopts_a_change` covers an adoption inside the lock's own save only.
- **Variant, plausible and not run:** `enable_touch_id` (`state/touch_id.rs:837-893`) takes its proof after such an adoption if the user toggles it within the tick before the queued event locks.
- **Fix:** in `locking.rs`, take `pending_header` together with `seal_pending` and seal only when `HeaderPrint::of(v)` equals it. Refuse Enable Touch ID while `PasswordChangedElsewhere` is queued.

### L-66. A failed re-open in the upgrade-first path locks through its own partial path

- **Where:** `format_upgraded`, the arm `Upgrade::Failed { locked: Some(..) }` (`crates/vault-app/src/state.rs:2737-2754`). It sets `locked`, calls `clear_session` and switches the screen. It does not call `lock()`.
- **What is skipped:** clearing our clipboard entry, closing the Settings sheet, the `lock_gen` bump, closing item windows, cancelling plaintext writes, resetting the Security forms and the key-mismatch flags.
- **Why now:** before W3 this arm ran only from an unlock, with nothing open. It is now reached from an unlocked session, with Settings open, when the upgrade-first save fails and the file cannot be opened again.
- **Reproduced by the session track** (scratch copy, A.3), for all three operations with a failing write and a garbage `vault.bin`: the session ended locked, `settings_open` was still true, `lock_gen` was unchanged, and the pasteboard still held the copied secret. The copy is cleared when its own timer ends (at most 90 s), not at the lock.
- **Guarantee broken:** 05 §3, every lock trigger goes through the same `lock()`.
- **Fix:** have the arm call `lock_screen` or `lock_with`.

### L-67. Per-sibling bookkeeping has no cap, and every planted foreign vault raises its own toast

- **Where:** `report_sibling_once` inserts into `sibling_reports` (`crates/vault-sync/src/synced/reconcile.rs:1200-1219`), `keep_merged` into `kept_copies` (`:656-665`), and the wait for blobs into `waiting_for_blobs` (`:801-818`), each without a size check. The comment at `synced.rs:883-886` says the maps are capped; 03 §2 caps only the pending list and the unreadable map, at 256 each.
- **What happens:** each sibling `*.vault` that holds another vault id adds an entry and emits `ForeignVault`, which the app turns into a toast (`crates/vault-app/src/state/sync.rs:777-779`). Each genuine copy of the vault under a name that is not a provider's conflict pattern adds an entry to `kept_copies`. Entries leave only when the sibling does, and `sibling_reports` survives a lock.
- **Reproduced** (sync track, A.5): 600 planted foreign vaults and 600 planted copies gave 600 `ForeignVault` events and 600 `ConflictAbsorbed` events. Memory is a few hundred bytes per entry; the practical harm is the flood of toasts.
- **Fix:** cap the three maps at `MAX_PENDING_CANDIDATES`, as `unreadable_conflicts` is capped, and emit at most one `ForeignVault` per poll. Correct the comment.

### L-68. URL values, item titles and note-link tooltips are drawn with bidi and invisible characters

- **Where:** the URL value (`crates/vault-app/src/screens/main/detail.rs:1047-1050`) and other text values (`:1070`) are drawn with `value.to_string()`, the title with `item.title.clone()` (`:815`), and a note link's tooltip is the raw href (`screens/main/notes.rs:1626-1637`). Field labels and attachment names go through `text::sanitize_label` and `text::sanitize_line`. The click opens the stored string: `browser_url` (`text.rs:299-311`) checks the scheme only.
- **Who can do it:** the author of a CSV or 1PUX the user imports; cells are stored as they are.
- **What happens:** a URL such as `https://evil.example/` followed by U+202E and a reversed address passes `browser_url`. macOS's URL parser accepts it (reproduced by the content track with a Swift probe). gpui lays lines out with CoreText, which applies bidi reordering, so the row should read as if a second, familiar address followed the first. That reordering was not looked at on screen.
- **Limit:** the real host still shows first, and `https://bank.example@evil.example` misleads without any bidi character. This makes a link harder to read; it does not hide where it goes.
- **Fix:** draw titles, URL values and link tooltips through `text::sanitize_line`, and show the parsed host in the tooltip.

### L-69. A URL that macOS cannot parse is written whole to stderr, and the click does nothing

- **Where:** gpui's `open_url` logs `Failed to create NSURL from string: {url}` at error level when `NSURL::URLWithString` returns nil (`gpui-pre-macos` 0.3.10, `src/platform.rs:802-805`). The app installs `env_logger` at `warn` (`crates/vault-app/src/main.rs:128-130`), under a comment that says log output must never include item contents. `browser_url` does not check that the string parses.
- **Reproduced, parsing** (content track, Swift probe): `NSURL` returns nil for `https://exa mple.com/a b`, `https://user:tok@[zz/x` and `http://%zz`. All three pass `browser_url`.
- **Effect:** a URL field's value, which can hold a token or user info, reaches stderr. Launched from the Finder that normally goes nowhere; launched from a terminal, or with stderr redirected, it is kept. The user also gets no "cannot open this link" message.
- **Fix:** parse the URL inside `browser_url` and return `None` when it fails; or switch off gpui's macOS log target in the logger.

### L-70. The Security form's inline error shows raw error text with absolute paths

- **Where:** `upgrade_format_then` maps the edit and save errors with `e.to_string()` (`crates/vault-app/src/state.rs:2612-2616`). The text becomes `Failure::Refused(error.clone())` (`state/security.rs:475`) and then `security.error` (`:555`). Only the toast goes through `error_text`.
- **Reproduced by the session track** (scratch copy): the inline error read `I/O error on /var/folders/…/t.vault/.vault.bin.tmp-…: Permission denied`. After the partial lock of L-66 the text stays on the open Settings sheet while the app is locked.
- **Rule broken:** L-36 and L-53, error texts shown to the user go through `error_text`.
- **Fix:** map with `error_text` at `state.rs:2612-2616`.

## 7. Informational findings

### I-43. gpui enables every `image` decoder in the app binary

`cargo tree -e features -i image` shows EXR, TIFF, WebP, HDR, DDS, TGA, QOI, PNM, farbfeld, GIF and BMP/ICO enabled through gpui, while the app asks for PNG and JPEG. None is reachable from a file the user picks: the icon path sniffs the type and decodes with a fixed format, and the QR path checks for PNG or JPEG before any decode. A future call to `with_guessed_format().decode()` would reach all of them.

### I-44. Second copies of `sha2` and `chacha20`, and `proptest` as a normal dependency, come in through gpui

`sha2` 0.11 arrives through `rust-embed`, and `chacha20` 0.10 through `proptest`, which is a normal (not dev) dependency of `gpui-pre` 0.3.10 and so ships in the dist build. The vault's own cryptography uses `chacha20poly1305` 0.10 with `chacha20` 0.9 and `sha2` 0.10 only. `deny.toml` matches what `CLAUDE.md` asks for: crates.io only, unknown git sources denied, licences an allowlist, wildcards denied. No action needed.

### I-45. The CFData copies of the Touch ID KEK are released unwiped

`crates/vault-macos/src/biometric.rs:435-437` and `:540`, by the Touch ID track's reading. The code states it; no entry in `docs/qa` or 04 does. Same class as the stated limits for the HKDF and HMAC states (01 §3).

### I-46. Leads that were not confirmed

- **Restore guard:** while the L-60 guard stays armed after a restore whose save failed, switching `vault.bin` between two genuine versions writes a full snapshot on each switch (`synced/restore.rs:387-425`). It needs every save in between to fail, which was not shown to be something an attacker can arrange.
- **Error repeats:** a conflicted package whose `attachments/` is a symlink raises `SyncEvent::Error` on each of its events (`reconcile.rs:1005-1017`). Toast spam at worst.
- **Partial lock and late results:** the arm of L-66 does not bump `lock_gen`, so a background result that lands right after it would be judged fresh. No task was found that can be running then.
- **A save on the main thread:** `upgraded_by_sync` can call `vault.save()` from the `Merged` handler (`state/sync.rs:718-723`). The handler normally runs on a clean vault.
- **Lock notices:** a writer of `settings.json` can plant or remove one of four fixed texts, and the unauthenticated key epoch on disk picks between two of them. 03 calls it a UI hint; no gain was found.
- **Key-mismatch re-entry:** `resolve_key_mismatch` takes its proven header after `vault.unlock`; if the session's own header wins the merge, the seven-day clock restarts on a proof of the file's password. It needs an unlocked session, which the threat model excludes.
- **Cancelled Touch ID prompts** are not counted toward the five failures (`touch_id.rs:812`). The system's biometric lockout still bounds wrong fingers.
- **`insert` where 02 says `try_insert`:** `state/viewer.rs:158` and `state/transfer.rs:581` call the panicking `insert`. A pre-check runs the same validation under the same borrow; no input was found that panics.
- **Password guesses through the vault file, reasoned from code and not run:** a file writer chooses the KDF parameters and can fill a header with up to 256 password slots, each wrapped under one guessed password. A slot that opens to a key that is not the vault's gives `Tampered`, after which the app opens its last verified copy and rewrites the file; no slot opening gives `WrongPassword` and no write. A folder watcher can tell the two apart, so one unlock tests up to 256 guesses at a cost the attacker chooses. That is far fewer than offline guessing against the real file reaches, so nothing practical is gained; the cost bound of M-11's fix does not change it.

Accepted before and seen again, not counted: a whole-file replacement by an older complete copy; the maximum KDF cost on the main vault file (L-01); the directory swap between check and use (03 §2); a conflicted copy handing over its key (W-b, see section 1); a value id derived from a deleted value staying in `prior` and in the markers (design §3 and Revision 4).

## 8. Controls verified as correct

The first group and the first two items of the second are the lead reviewer's own reading. The rest are the tracks' readings, which the lead reviewer did not re-verify item by item; the one that was checked again (retention across versions) needed a correction and carries it.

### Cryptography and format

- Format 5 adds no cryptography: the same AEAD, HKDF and manifest, with 5 in every AAD. `crypto.rs` has no comparison code of its own.
- The read normal form (`lineage::normalize`) clamps and drops what an authenticated but hostile file carries; the encoder writes the three lists in an order that depends on content only.
- A value id never leaves the ciphertext: `Rev` has no `Display`, a redacted `Debug` and no public accessor. Outside core the app holds only a per-process keyed hash of it (`state/session.rs:97-112`), and the CLI prints none.
- The key refusals of `merge_from_5` hold in both directions: a newer-version copy with the lesser key epoch, and equal epochs over different keys, compared by `local_state_tag`. The header tuple is unchanged, and an unstamped peer header is never adopted.
- `upgrade_format` verifies the password against the vault key the session runs on, re-wraps password slots only, and stamps the header at its own stamp plus one.

### Storage and sync

- The cross-version merge helper upgrades only a side the password opens, in memory, and tries the merge exactly once more.
- A password that opens neither the file nor the session changes nothing; a session upgraded on the say-so of an unauthenticated file header is not saved while the mismatch stands, and ends where the app's own upgrade would have taken it.
- New files are created 0600 and folders 0700, never briefly wider. Every open is no-follow and must be a regular file.
- `discard.rs` works through a directory handle and deletes a vault file only after a no-replace rename and a hash match.
- Retention deletes a snapshot only when a keeper holds everything it holds (`holds_everything`, `crates/vault-sync/src/backup.rs:825-835`): a merge that changes an item, takes the header, or is refused (`StaleKeyEpoch`) keeps the snapshot. Across versions that means a format 4 keeper never stands in for a format 5 snapshot (the merge takes the header), while a format 5 keeper under the same key does stand in for a format 4 snapshot of content it holds. Nothing is lost by that, but the local backups folder is therefore not a lasting source of a pre-upgrade (format 4) copy: one that must be kept should be copied out by hand. (Lead's reading of the code; the sync track had read this as "never across versions".)
- Blobs copied from a conflicted package are looked up by id from the merged vault's references, size-checked on the open handle and authenticated chunk by chunk; another vault's blob cannot authenticate.

### Application

- No ordering of lock, sync and a pending prompt lets Touch ID open the vault after a password or key change, apart from L-65. Format 5 does not reopen findings 12 or 62.
- No path clears a "password required" state without a password unlock. No password is kept between the two entries of the two-password prompt.
- Only `http` and `https` reach `open_url`.
- Every copy of a secret in the files read goes through the concealed, expiring path.
- Plaintext output is created exclusive at 0600, stripped of ACLs and quarantined before it is published.

### macOS integration, CLI, scripts and dependencies

- Keychain and Secure Enclave attributes match 04 §2: this device only, biometry current set, not synchronizable, a fresh `LAContext`, no passcode fallback.
- `device.rs`, `quarantine.rs` and `acl.rs`: no-follow, capped, fail closed.
- Every CLI output path goes through `sanitize_line`, errors and file names included. `attach get` refuses an existing target and publishes only an authenticated file.
- The generator draws from `OsRng` without modulo bias; TOTP bounds digits and period.
- Entitlements are empty or the three-key template, checked for equality. `package.sh` builds `--profile dist --locked` after `cargo deny`.

## 9. Remediation plan

### First

1. M-11 (vault-sync): the cost bound before a copy is tried with the password, with a test at the maximum parameters.
2. M-12, L-66, L-70 (vault-app, one path): save or refuse a dirty session, lock the old handle before replacing it, send the failed re-open through `lock()`, map the error with `error_text`. Probe tests A.3 become the regression tests.
3. L-64 (vault-app): hold events while an unlock runs, with a test that ticks between the work and the finish. Then the owner's decision on W-b (section 1).

### Next

- L-65 (vault-app): the `pending_header` check in the lock's save; refuse Enable Touch ID while a password change is queued.
- L-67 (vault-sync): cap the three maps; one `ForeignVault` per poll; the comment at `synced.rs:885`.
- L-68, L-69 (vault-app): sanitise titles, URL values and tooltips; validate in `browser_url`.

### Housekeeping

- I-45: state the limit in 04 §2.
- 02: either `try_insert` in the two callers or the sentence corrected.
- The probe sources of this review are in the appendix; the scratch folder they were built in is cleaned by the system within days.

## 10. Limits of this review

- The lead reviewer read the format 5 core and vault-sync's key handling; the rest was read by four tracks, each once. `vault.rs` and `vault/restore.rs` were read in part, `format.rs` only in its version 5 changes.
- Not read in depth: `persist.rs` beyond the Touch ID entry, `clipboard.rs` internals, `autolock.rs`, `screens/main/notes.rs` beyond links and images, `bounded_read.rs`, `listing.rs`, `search.rs`, `vault-core/src/attachment.rs`, `vault-sync/src/cloud.rs` beyond its interface, `scripts/sync-lab`.
- The app was not built by the lead reviewer or launched by anyone. The probe tests of M-12, L-66 and L-70 ran in a scratch copy of the workspace made by the session track; the lead reviewer read the probes and the code they exercise and did not re-run them.
- L-64 rests on reading. Its frequency is arithmetic on a one-second tick and a window of at least 200 ms.
- Timings are from one Mac. M-11's end-to-end figures are from a debug build.
- No fuzzing, no property tests and no full test run. The merge laws of format 5 were not re-derived; the review relies on the in-crate laws and the earlier package reviews for them.
- The tracks are instances of the same family of models as the builders. They were told to check the record before reporting and the lead reviewer re-read their findings, but shared blind spots are possible.

## Appendix A. Reproductions

Each probe is a scratch crate outside the repository. The vault-sync probes use this manifest, as `qa/spec-checks/Cargo.toml` does, with the repository's `rust-toolchain.toml` copied beside it:

```toml
[package]
name = "probe"
version = "0.1.0"
edition = "2024"

[dependencies]
vault-sync = { path = "<repository>/crates/vault-sync", features = ["test-support"] }
vault-core = { path = "<repository>/crates/vault-core", features = ["sync"] }
tempfile = "^3.13.0"

[profile.dev.package."*"]
opt-level = 1
```

### A.1 M-11, one derivation

`argon2 = { version = "=0.5.3", default-features = false, features = ["alloc", "zeroize"] }`, `cargo run --release`:

```rust
use argon2::{Algorithm, Argon2, Params, Version};
use std::time::Instant;
fn main() {
    for (m, t, p) in [(65536u32, 3u32, 4u32), (1024 * 1024, 1, 1), (1024 * 1024, 16, 1), (1024 * 1024, 16, 64)] {
        let params = Params::new(m, t, p, Some(32)).unwrap();
        let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = [0u8; 32];
        let s = Instant::now();
        a.hash_password_into(b"probe-password", &[7u8; 32], &mut out).unwrap();
        println!("m={} KiB t={} p={} -> {:.2} s", m, t, p, s.elapsed().as_secs_f64());
    }
}
```

Output: `0.13 s`, `0.81 s`, `9.28 s`, `9.52 s`.

### A.2 M-11, end to end

Arguments: copies, `m_cost_kib`, `t_cost` (run as `8 1048576 16`).

```rust
// Probe: planted conflicted copies whose plaintext header asks for the maximum Argon2 costs,
// tried with the password at every password unlock (format 5 package 5).
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;
use vault_core::{KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncedVault};

fn replace_all(hay: &mut [u8], from: &[u8], to: &[u8]) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i + from.len() <= hay.len() {
        if &hay[i..i + from.len()] == from {
            hay[i..i + from.len()].copy_from_slice(to);
            n += 1;
            i += from.len();
        } else {
            i += 1;
        }
    }
    n
}

fn plant(dir: &Path, copies: usize, bytes: &[u8], flip: u8) {
    for i in 0..copies {
        let p = dir.join(format!("Mine {}.vault", i + 2));
        let _ = fs::create_dir(&p);
        let mut b = bytes.to_vec();
        let last = b.len() - 1;
        b[last] ^= flip.wrapping_add(i as u8);
        fs::write(p.join("vault.bin"), &b).unwrap();
    }
}

fn main() {
    let copies: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(2);
    let m: u32 = std::env::args().nth(2).and_then(|s| s.parse().ok()).unwrap_or(1024 * 1024);
    let t: u32 = std::env::args().nth(3).and_then(|s| s.parse().ok()).unwrap_or(16);
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("Mine.vault");
    let pw = SecretString::new("correct horse battery staple".to_owned());
    let hooks: Arc<dyn vault_sync::CloudHooks> = Arc::new(NoopHooks);
    let mut v = SyncedVault::create(&pkg, &pw, KdfParams::for_tests(), Uuid::new_v4(), hooks.clone()).unwrap();
    let ours_id = v.vault().unwrap().vault_id();

    // Attacker: any vault, any password, KDF at the parser's ceiling; then our vault id
    // written into its plaintext header.
    let kdf = KdfParams { m_cost_kib: m, t_cost: t, p_cost: 1, salt: [7u8; 32] };
    let evil_pkg = dir.path().join("evil-src");
    let t0 = Instant::now();
    let evil = SyncedVault::create(&evil_pkg, &SecretString::new("attacker".to_owned()), kdf, Uuid::new_v4(), hooks.clone()).unwrap();
    println!("one Argon2 at m={m} KiB t={t}: {:?} (create)", t0.elapsed());
    let evil_id = evil.vault().unwrap().vault_id();
    drop(evil);
    let mut bytes = fs::read(evil_pkg.join("vault.bin")).unwrap();
    fs::remove_dir_all(&evil_pkg).unwrap();
    let n = replace_all(&mut bytes, evil_id.as_bytes(), ours_id.as_bytes());
    println!("vault id occurrences patched: {n}");
    assert!(vault_core::LockedVault::parse(&bytes).unwrap().vault_id() == ours_id);

    // Baseline unlock.
    v.lock();
    let t0 = Instant::now();
    v.unlock(&pw).unwrap();
    println!("baseline password unlock: {:?}", t0.elapsed());

    plant(dir.path(), copies, &bytes, 0);
    v.start_watching().unwrap();
    std::thread::sleep(std::time::Duration::from_millis(800));
    while v.poll() > 0 {}
    for round in 0..3u8 {
        v.lock();
        if round == 2 {
            // Change one byte in each planted copy: new bytes, the N3 memo no longer applies.
            plant(dir.path(), copies, &bytes, 0x40);
        }
        let t0 = Instant::now();
        v.unlock(&pw).unwrap();
        println!("round {round}: password unlock with {copies} planted copies: {:?}", t0.elapsed());
        std::thread::sleep(std::time::Duration::from_millis(800));
        while v.poll() > 0 {}
    }
}
```

Output as the track reported it (debug build): one derivation 10.6 s; baseline unlock 4.6 ms; with 8 copies 83.4 s; the same bytes again 22 ms; after the one-byte change 90.7 s; peak memory 1.09 GB.

### A.3 M-12, L-66 and L-70

Two tests appended to `crates/vault-app/src/state/upgrade_first_tests.rs` in a scratch copy of the workspace. They use that file's own helpers (`mac`, `app_on`, `Op`, `wait_for`, `has`, `toast`, `V4_EMPTY`) and print what they find.

```rust
fn probe_list(dir: &Path, out: &mut Vec<String>) {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                probe_list(&p, out);
            } else {
                out.push(p.display().to_string());
            }
        }
    }
}

/// PROBE (security scan): an unsaved edit in the session before an upgrade-first
/// operation whose save fails.
#[gpui::test]
fn probe_unsaved_edit_on_failed_upgrade_first(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    for op in [Op::Recalibrate, Op::ChangePassword, Op::RotateKey] {
        let dir = tempfile::tempdir().unwrap();
        let (pa, a) = mac(dir.path(), "a", V4_EMPTY);
        let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
        state.update(cx, |s, _| {
            let t = now();
            s.vault
                .as_mut()
                .unwrap()
                .edit(|v| v.insert(Item::new("UNSAVED", Uuid::nil(), t), t))
                .unwrap();
        });
        let before = state.read_with(cx, |s, _| {
            (has(s, "UNSAVED"), s.vault.as_ref().unwrap().is_dirty())
        });
        let ro = pa.clone();
        vault_sync::before_next_primary_write_for_tests(move || {
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
        });
        op.run(&state, pw(), cx);
        std::fs::set_permissions(&pa, std::fs::Permissions::from_mode(0o700)).unwrap();
        let after = state.read_with(cx, |s, _| {
            (
                s.locked,
                has(s, "UNSAVED"),
                s.vault.as_ref().unwrap().is_dirty(),
                toast(s),
                s.security.error.clone(),
            )
        });
        let mut files_before_lock = Vec::new();
        probe_list(dir.path(), &mut files_before_lock);
        state.update(cx, |s, cx| s.lock(cx));
        assert!(wait_for(&state, cx, |s| s.busy.is_none()));
        let mut files = Vec::new();
        probe_list(dir.path(), &mut files);
        eprintln!(
            "PROBE {op:?}: before (has, dirty)={before:?}\n  after (locked, has, dirty, toast, err)={after:?}\n  files before lock={files_before_lock:#?}\n  files after lock={files:#?}"
        );
    }
}

/// PROBE (security scan): the save after the upgrade step fails AND the file cannot be
/// re-read: the session "locks" through `format_upgraded`'s own branch.
#[gpui::test]
fn probe_partial_lock_on_failed_upgrade_first(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    use crate::clipboard::fake::FakePasteboard;
    for op in [Op::Recalibrate, Op::ChangePassword, Op::RotateKey] {
        let dir = tempfile::tempdir().unwrap();
        let (pa, a) = mac(dir.path(), "a", V4_EMPTY);
        let (state, _bio) = app_on(a, &dir.path().join("local"), cx);
        let board = FakePasteboard::default();
        let gen_before = state.update(cx, |s, cx| {
            s.set_pasteboard(Box::new(board.clone()));
            s.copy_value_for_window(SecretString::new("hunter2-secret".into()), cx);
            s.settings_open = true;
            s.lock_gen
        });
        let ro = pa.clone();
        vault_sync::before_next_primary_write_for_tests(move || {
            std::fs::write(ro.join(VAULT_FILE_NAME), b"garbage, not a vault").unwrap();
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).unwrap();
        });
        op.run(&state, pw(), cx);
        std::fs::set_permissions(&pa, std::fs::Permissions::from_mode(0o700)).unwrap();
        let after = state.read_with(cx, |s, _| {
            (
                s.locked,
                s.settings_open,
                s.lock_gen == gen_before,
                board.contents(),
                s.security.error.clone(),
                toast(s),
                s.screen == Screen::Unlock,
            )
        });
        eprintln!(
            "PROBE2 {op:?}: (locked, settings_open, lock_gen_unchanged, pasteboard, sec_error, toast, unlock_screen)={after:?}"
        );
    }
}
```

Output as the track reported it. First probe, each operation: before `(has, dirty) = (true, true)`; after, unlocked, the item absent, not dirty; no Unsaved edits copy after the lock; the only backup the pre-write snapshot, without the item; the inline error `I/O error on /var/folders/…/a/t.vault/.vault.bin.tmp-…: Permission denied` (L-70). Second probe, each operation: locked, `settings_open` true, `lock_gen` unchanged, the pasteboard still holding `hunter2-secret`.

### A.4 L-65, vault-sync half

```rust
//! M1 changes its password; its save merges another Mac's later password change and then
//! fails to write. Question: what header does the session hold afterwards, and does the
//! NEXT save (the lock's) raise PasswordChangedElsewhere again?
use std::os::unix::fs::PermissionsExt as _;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use vault_core::{KdfParams, SecretString, SlotKind, Uuid};
use vault_sync::{NoopHooks, SyncEvent, SyncedVault};

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}
fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}
fn pw_slots(v: &SyncedVault) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = v
        .vault()
        .unwrap()
        .slots()
        .filter(|(_, k)| *k == SlotKind::Password)
        .map(|(id, _)| id)
        .collect();
    ids.sort_unstable();
    ids
}
fn fresh_kdf(v: &vault_core::UnlockedVault) -> KdfParams {
    KdfParams { salt: KdfParams::recommended().salt, ..v.header().kdf.clone() }
}

fn main() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("t.vault");
    let mut m1 = SyncedVault::create(
        &path, &secret("pw-zero"), KdfParams::for_tests(), Uuid::new_v4(), Arc::new(NoopHooks),
    )
    .unwrap();
    let proven = pw_slots(&m1);
    println!("M1 proven password slots (P0 header): {}", proven.len());

    // Another Mac changes the password, stamped one hour ahead (its header wins a merge).
    let mut m2 = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    m2.unlock(&secret("pw-zero")).unwrap();
    m2.edit(|v| {
        let kdf = fresh_kdf(v);
        v.change_password(&secret("pw-zero"), &secret("pw-other-mac"), kdf, now_ms() + 3_600_000)
    })
    .unwrap()
    .unwrap();
    m2.save().unwrap();
    let theirs = pw_slots(&m2);
    drop(m2);

    // M1: Change Password whose save cannot write (package folder read-only).
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o500)).unwrap();
    let op_events = m1.subscribe();
    m1.edit(|v| {
        let kdf = fresh_kdf(v);
        v.change_password(&secret("pw-zero"), &secret("pw-mine"), kdf, now_ms())
    })
    .unwrap()
    .unwrap();
    let mine = pw_slots(&m1);
    let saved = m1.save();
    let adopted_in_op = op_events.try_iter().any(|e| e == SyncEvent::PasswordChangedElsewhere);
    println!("op save: {:?}", saved.as_ref().map_err(|e| e.to_string()));
    println!("op raised PasswordChangedElsewhere: {adopted_in_op}");
    println!("after failed op save: dirty={} header==theirs:{} header==mine:{} header==proven:{}",
        m1.is_dirty(), pw_slots(&m1) == theirs, pw_slots(&m1) == mine, pw_slots(&m1) == proven);

    // The lock's save, as locking.rs does it: subscribe, save, look for the event.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
    let lock_events = m1.subscribe();
    let lock_saved = m1.save();
    let adopted_in_lock = lock_events.try_iter().any(|e| e == SyncEvent::PasswordChangedElsewhere);
    println!("lock save: {:?}", lock_saved.as_ref().map_err(|e| e.to_string()));
    println!("lock save raised PasswordChangedElsewhere: {adopted_in_lock}");
    println!("after lock save: dirty={} header==theirs:{} header==mine:{}",
        m1.is_dirty(), pw_slots(&m1) == theirs, pw_slots(&m1) == mine);
    println!(
        "locking.rs:94 condition (saved.is_ok() && !password_changed) = {}",
        lock_saved.is_ok() && !adopted_in_lock
    );
    // What is on disk opens with the other Mac's password only.
    let mut check = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    println!("disk opens with pw-mine: {}", check.unlock(&secret("pw-mine")).is_ok());
    println!("disk opens with pw-other-mac: {}", check.unlock(&secret("pw-other-mac")).is_ok());
}
```

Output as the track reported it: after the failed save the session holds the other Mac's password slots and is dirty; the next save returns `Ok` and raises no event, so the condition of `locking.rs:94` is true; the file on disk opens with the other Mac's password and not with this Mac's.

### A.5 L-67

Argument: the number of planted packages of each kind (run as `600`).

```rust
use std::fs;
use std::sync::Arc;
use std::time::{Duration, Instant};
use vault_core::{KdfParams, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncEvent, SyncedVault};

fn main() {
    let n: usize = std::env::args().nth(1).and_then(|s| s.parse().ok()).unwrap_or(600);
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("Mine.vault");
    let pw = SecretString::new("correct horse battery".to_owned());
    let hooks: Arc<dyn vault_sync::CloudHooks> = Arc::new(NoopHooks);
    let mut v = SyncedVault::create(&pkg, &pw, KdfParams::for_tests(), Uuid::new_v4(), hooks.clone()).unwrap();
    // A foreign vault (another id) as the attacker would make with any build.
    let other = dir.path().join("Foreign-src.vault");
    let f = SyncedVault::create(&other, &pw, KdfParams::for_tests(), Uuid::new_v4(), hooks.clone()).unwrap();
    let foreign_bytes = fs::read(other.join("vault.bin")).unwrap();
    drop(f);
    fs::remove_dir_all(&other).unwrap();
    let ours = fs::read(pkg.join("vault.bin")).unwrap();
    for i in 0..n {
        let p = dir.path().join(format!("planted-foreign-{i}.vault"));
        fs::create_dir(&p).unwrap();
        fs::write(p.join("vault.bin"), &foreign_bytes).unwrap();
        let q = dir.path().join(format!("planted-copy-{i}.vault"));
        fs::create_dir(&q).unwrap();
        fs::write(q.join("vault.bin"), &ours).unwrap();
    }
    let rx = v.subscribe();
    v.start_watching().unwrap();
    let t = Instant::now();
    let mut polls = 0;
    loop {
        let w = v.poll();
        polls += 1;
        if w == 0 { std::thread::sleep(Duration::from_millis(50)); if v.poll() == 0 { break; } }
    }
    let (mut foreign, mut absorbed) = (0, 0);
    for e in rx.try_iter() {
        match e {
            SyncEvent::ForeignVault => foreign += 1,
            SyncEvent::ConflictAbsorbed { .. } => absorbed += 1,
            _ => {}
        }
    }
    println!("n={n} polls={polls} elapsed={:?} ForeignVault events={foreign} ConflictAbsorbed={absorbed}", t.elapsed());
}
```

Output as the track reported it, for 600: 600 `ForeignVault` events and 600 `ConflictAbsorbed` events.
