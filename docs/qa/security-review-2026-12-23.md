# The Vault: security review (the format 5 only build, whole tree)

| | |
|---|---|
| **Date** | 2026-12-23 |
| **Commit reviewed** | `3b9cc1a` (branch `main`, clean tree). The scan started on `3318ee7`; the owner committed `3b9cc1a` during it, six files, documents only (`git diff 3318ee7..3b9cc1a` touches no code). Line numbers are this commit's |
| **Previous reviews** | `docs/qa/security-review-2026-12-22.md` (commit `224b674`, ids up to M-12, L-70, I-46); the reviews made inside the work since, recorded in `PROGRESS.md` (the fix set of `bc31ec9` with its W1 to W4, the four reviews of the removal of formats 1 to 4, the review of the split of the app state code) |
| **Scope** | The five crates as they stand after the removal of formats 1 to 4, weighted to what the 2026-12-22 scan listed as not read in depth and to the fixes that had one review or none. vault-macos has not changed since `224b674`, where one track read all of it, and was not read again |
| **Method** | The lead reviewer read the format decoder's entry points, unlock, the crypto layer and the key adoption in vault-sync, ran the baseline and the static checks, and re-read the code behind every finding. Three parallel read-only tracks covered vault-sync, the app's session layer, and content handling with the CLI. Each track checked `docs/qa/`, the specs and `docs/decisions/` before reporting. Probes were built outside the repository |
| **Prepared by** | Claude Code (AI review). This is not an independent professional audit and does not replace one |
| **Finding ids** | Continue the earlier numbering: M-13 and M-14, L-71 to L-75, I-47 to I-52 |

## 1. Verdict

**No way was found for someone who holds no key of the vault to read secrets or forge vault content.** No Critical or High finding.

One finding concerns a person who holds a vault key from BEFORE a key replacement and can write to the vault's folder: when the master password was kept at the replacement, that person can still put content into the vault (M-13). The code does what 03 §6 says, so this is first a decision for the owner.

| Severity | New | Nature |
|---|---|---|
| Critical | 0 | |
| High | 0 | |
| Medium | 2 | One integrity (content from a holder of a replaced vault key is merged at a plain password unlock). One availability (search and list sorting stall the main thread after a hostile import) |
| Low | 5 | Two losses of unsaved edits with no attacker, each needing a narrow sequence around a vault switch or a quit; one incomplete earlier fix (W2 of the `bc31ec9` review); one way for planted files to keep a genuine copy unmerged; one display gap |
| Informational | 6 | Four small gaps that fail towards a warning or change nothing an attacker could not do anyway, one lint result in the ledger, and notes |

Every finding of the 2026-12-22 review is fixed or went with the code it sat in (section 4).

### The five things to do first

1. **M-13: decide whether a conflicted copy under another vault key may be merged at a plain unlock.** Today it is, whenever its header loses the merge. A holder of the key from before a replacement uses exactly that.
2. **M-14: keep a folded search text and a sort key per item instead of folding every title, tag and note at each keystroke and list refresh.** After an import of 1,000 long titles the "Recently modified" sort blocks the main thread for about a minute per refresh.
3. **L-71: after a vault switch, make quit wait for work still running for the closed vault.** Two sequences lose unsaved edits today; both were reproduced.
4. **L-72: let quit wait as long as a task that holds an unsaved vault can take.** The wait is 30 s; the task's own bounds add up to about 40 s plus the password derivation.
5. **L-74: do not let copies that already failed with the password take the eight password tries of an unlock.** Eight planted copies keep a genuine copy unmerged for as long as they exist.

### A decision for the owner

M-13. 03 §6 says: "A copy whose merge keeps the session's key (a copy opened with our key, or one under another key whose header loses) is merged at the unlock." The review of 2026-12-22 (W-b) and the owner's decision that followed protect the KEY: a copy whose header would win is offered, not merged. The CONTENT of a copy under another key is still merged without a question when its header loses. Options:

- **(a) Offer every copy the session's key does not open.** A plain unlock merges only copies under the session's own key; any other copy the password opens is left in place and offered, and merged at the explicit step. Cost: a Mac that was still on the old key when it made edits needs one more password entry on the Mac that replaced the key, and the prompt needs a second wording ("holds changes made under an earlier vault key").
- **(b) Offer a copy only when its key epoch is below the session's.** Not enough on its own. It stops the copy of A.1, whose header was left as it was. But the key epoch of a copy is vouched for only by the copy's own key (01 §2), so the holder of the old key can write the session's epoch into the header with an earlier stamp: the header then still loses (`merge/five.rs:197-209` ranks the epoch, then the stamp) and the content is merged as today. This variant was not run; it follows from those two rules.
- **(c) Keep the rule and state the limit** in 01 §3, 03 §6 and the Replace Key text: replacing the key alone does not stop a holder of the old key from adding content; replacing the key together with the master password does (the old slot then no longer opens with the typed password).

The lead reviewer recommends (a): it is the rule 01 §2 already gives for the key ("proves only that someone who knew this password once wrapped its key") applied to what the copy holds.

### What has not been verified

- **The GUI was not driven.** The probes of L-71 ran as tests in a scratch copy of the workspace, on gpui's test executor with its test clock.
- **The sort timings of M-14 are from a standalone copy of the two comparators**, not from the running app. The search timings are from the real `vault_core::search`.
- **L-72 was not run.** It is arithmetic on three constants and one read of the quit path.
- **L-73, L-75 and I-47 to I-50 rest on reading.**
- **Touch ID, the Keychain and the Secure Enclave on hardware, any signed build, and a real iCloud or Dropbox folder.**
- **vault-macos was not read again** (unchanged since `224b674`).

## 2. Scope and method

### What changed since the previous review

Twelve commits since `224b674`:

- `bc31ec9`: the fixes of the 2026-12-22 review. The KDF cost bound for conflicted copies (M-11), the capped per-sibling maps (L-67), the key offer (a plain unlock never takes a vault key from a copy; `accept_key_from_copies`, `vault sync --accept-key`, the app's prompt), the lock-save seal check (L-65), sanitised titles and URLs and the hand-written URL check (L-68, L-69), and the four follow-up fixes W1 to W4, which had no review of their own.
- Nine commits that remove formats 1 to 4: this build reads and writes format 5 only, a file labelled otherwise is refused at its first ten bytes and never overwritten. vault-core lost about 6,100 source lines and gained 1,900.
- `f90259d`: the app's `state.rs` and `state/sync.rs` split into thirteen files, moved without change.
- `3318ee7` and `3b9cc1a`: the specs rewritten in the present tense, their history moved to `docs/decisions/`.

No dependency changed (one comment in `crates/vault-core/Cargo.toml`). vault-macos did not change.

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
| Lead reviewer | vault-core: `VaultFile::parse` and the version refusal, `Header::read`, the head of the pre-scan, `unlock_with_vault_key`, all of `crypto.rs`, `kdf.rs` and `attachment.rs`, the head of `vault/restore.rs`. vault-sync: `open_conflict`, `merge_conflict`, `offer_key`, `accept_offers`, `Typed` and `Adopt`, `within_cost` in `synced/reconcile.rs`; `open_with`, `accept_key_from_copies`, `lock` and `drop_session` in `synced.rs`. vault-app: the sanitisers and `browser_url` in `text.rs`, the Touch ID state diff since `224b674`, and the code behind every finding. The CLI diff since `224b674`. The static checks, the dependency checks and the baseline of section 3 | Four probe tests for L-71 in a scratch copy of the workspace (A.4). A timing probe of the core search (A.2). The tracks' probes of M-13, L-74 and M-14 run again, with the scratch sources compared to the repository's first |
| vault-sync | Key adoption and the offer, the KDF bound, the caps, what is written, renamed, deleted or pruned against the version label, the residue of the dead-code removal, `cloud.rs`, and `vault sync` in the CLI | One probe file with two tests against vault-sync (A.1, A.3) |
| App session layer | Lock by every trigger, background task results, the key-offer prompt and accept, the save-blocked states, `persist.rs`, `clipboard.rs`, `autolock.rs`, the Security form | None (the track read only; the lead reviewer wrote and ran the probes) |
| Content and CLI | `browser_url` and every URL open, display of hostile text, the Markdown notes renderer, per-keystroke work, the importers, plaintext output and logs, icon and QR decoding, the CLI's printing and file output, the generator and TOTP | A timing probe of the core search, a standalone copy of the list comparators, a Swift probe of `NSURL` parsing |

Each finding is marked **Reproduced** (run, with the output stated), **Traced** (followed in code, not run) or **Plausible** (needs a runtime or hardware check).

## 3. Checks run

All on `3b9cc1a`, one run each, after `cargo clean --profile dev` (the debug folder held 218,647 files; `target/release` was left).

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` (root and `qa/spec-checks`) | pass |
| `cargo build --workspace` | pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | pass |
| `cargo nextest run --workspace --exclude vault-app --exclude vault-macos --no-fail-fast` | 1,549 passed, 7 skipped |
| `cargo nextest run -p vault-core --features sync --no-fail-fast` | 785 passed, 5 skipped |
| `VAULT_SKIP_GUI_TESTS=1 cargo test -p vault-macos` | 116 passed, 8 ignored (12 test binaries) |
| `cargo test -p vault-app` | 1,161 passed, 2 ignored |
| `cd qa/spec-checks && cargo nextest run --no-fail-fast` | 576 passed of 576 (2 slow) |
| `qa/spec-checks/cli/run_all.sh`, `cli/hunt_1222.sh` | 234 passed, 15 passed |
| `bash scripts/tests/scan_1205_e7.sh` | 19 passed |
| `cargo deny check` (root) | advisories, bans, licenses, sources all ok; warnings are duplicate versions only |
| `cargo audit` (root) | No vulnerability. The same 9 "unmaintained" warnings as on 2026-12-22: `chrono`, `instant`, `paste`, `rustls-pemfile`, `rustybuzz`, `ttf-parser`, `zbus_names`, `zvariant`, `zvariant_derive` |
| `cargo audit` (`qa/spec-checks`, `fuzz`) | No vulnerability. One warning each (`chrono` unmaintained) |
| `cd qa/spec-checks && cargo clippy -- -D warnings` | pass. With `--all-targets` it fails on six style lints in three test files (I-51) |
| Fuzz, `cargo +nightly fuzz run <target> -- -max_total_time=120`, after `./seed.sh` | No crash in any of the 11 targets and no artifact written. Runs per target: `vault_parse` 728,840; `vault_unlock_key` 161,979; `vault_unlock_password` 44,363; `inner_payload` 419,593; `import_1pux` 887,358; `import_1pux_json` 832,798; `import_csv` 525,481; `totp_uri` 1,150,980; `attachment_blob` 47,184; `export_csv_roundtrip` 342,603; `merge_pair` 7,054 |
| `unsafe` | Only in vault-macos (`#![forbid(unsafe_code)]` in vault-core and vault-sync; none in the CLI or the app). Each of its 78 sites has a `SAFETY` comment within eight lines above, or, for the three `unsafe fn` declarations in `window.rs`, a `# Safety` section |
| vault-core purity | No `std::fs`, `std::net`, `std::process`, `std::env` or `tokio`. One clock read, `Instant::now` in `KdfParams::calibrate` (`kdf.rs:134`) |
| Randomness | `OsRng` only. No `thread_rng`, seeded generator or `rand::random` outside tests |
| Secrets in the repository | No key, certificate, provisioning profile, `.env`, settings file or vault package outside the fixtures is tracked, and none was ever added in the history (`git log --all --diff-filter=A --name-only`). Token patterns match test strings only |
| Environment switches | `VAULT_ALLOW_SCREEN_CAPTURE` and the CLI's quarantine skip are read in debug builds only (`root.rs:52-58`, `vault-cli/src/main.rs:983-995`). `--kdf-test-params` needs the flag and `VAULT_DEV_KDF=1`. `VAULT_DEVICE_ID` is read in every build (`vault-macos/src/device.rs:56`; open since 2026-12-07, unchanged) |
| Repository after the scan | Unmodified apart from this report and the `PROGRESS.md` entry. The tests left no change in the tree |

## 4. The findings of 2026-12-22

| Finding | State on `3b9cc1a` |
|---|---|
| M-11 (KDF cost of a conflicted copy) | Fixed in `bc31ec9`: `within_cost` before the one derivation site for copies (`reconcile.rs:1003-1009`, `:1908-1911`). Read by the lead reviewer and the vault-sync track; tests in `crates/vault-sync/tests/review_1222.rs` |
| M-12, L-66, L-70 (the upgrade-first path) | Gone with the path. No `upgrade_format`, `SessionUpgraded`, `StaleKeyEpoch` or two-password prompt is left in the sources |
| L-64 (lost key-change notice) | Replaced by the key offer: a plain unlock takes no key from a copy. See M-13 for what it still takes |
| L-65 (lock save seals without the header check) | Fixed: `locking.rs:190-215` seals only for the header the proof was made for; `enable_touch_id` handles queued events first |
| L-67 (uncapped bookkeeping) | Fixed: caps, a separate budget for foreign vaults, `candidates_over_cap()`. Two residuals: L-74 and I-49 |
| L-68 (bidi in titles, URLs, tooltips) | Fixed for those. Tags were not part of it: L-75 |
| L-69 (unparseable URL logged) | Fixed: `browser_url` lets through only what `NSURL` parses (the content track's Swift probe; the lead reviewer's reading) |
| I-43, I-44 | Unchanged: no dependency changed |
| I-45 | Stated in 04 §2 |
| W1 of the `bc31ec9` review (accept not bound to the offered bytes) | Holds: the hash is taken on the buffer that is parsed and merged and compared in `Typed::adopts` (`reconcile.rs:950`, `:1551-1553`, `:1896-1902`). Two independent readings |
| W2 (event order, cleanup after an accepted key) | The order holds in vault-sync (`reconcile.rs:1168-1176`). The app's cleanup is skipped in three arms: L-73 |
| W3 (foreign vaults silence an offer) | Holds |

## 5. New findings summary

| ID | Severity | Status | Crate | Title |
|---|---|---|---|---|
| M-13 | Medium (integrity) | Reproduced by the track's probe; run again by the lead reviewer | vault-sync | A holder of the vault key from before a replacement puts content into the vault at the next plain password unlock |
| M-14 | Medium (availability) | Search Reproduced by two probes; sort measured in a standalone copy; app path Traced | vault-core, vault-app | Search and list sorting fold every item's text on the main thread at each keystroke and refresh |
| L-71 | Low | Reproduced by four probe tests | vault-app | After a vault switch, quit does not wait for work still running for the closed vault |
| L-72 | Low | Traced; the timing is arithmetic, not run | vault-app | The quit wait is shorter than a task that holds an unsaved vault can take |
| L-73 | Low | Traced by two readings | vault-app | The cleanup after a key taken from a conflicted copy is skipped when the vault is closed or locked during the step |
| L-74 | Low | Reproduced by the track's probe; run again by the lead reviewer | vault-sync | Eight planted copies take every unlock's password tries |
| L-75 | Low | Traced; the on-screen effect not checked | vault-app | Tags are drawn with bidi, control and invisible characters |
| I-47 | Informational | Traced | vault-app | Two more steps skipped when a task ends closed or locked |
| I-48 | Informational | Traced | vault-cli | `vault sync` exits 0 while a merged package is kept waiting for blobs |
| I-49 | Informational | Traced | vault-sync | A key offer can leave `key_offers()` without a report |
| I-50 | Informational | Traced | vault-sync, specs | Damaged copies are pruned by name whatever their version label |
| I-51 | Informational | Tool output | ledger | Six style lints in the ledger's tests under `--all-targets` |
| I-52 | Informational | Read | several | Notes and leads that were not confirmed |

## 6. Medium findings

### M-13. A holder of the vault key from before a replacement puts content into the vault at the next plain password unlock

**Reproduced** (A.1). `crates/vault-sync/src/synced/reconcile.rs:994-1013`, `:1130-1161`, `:1162-1210`; 03 §6 step 2 "Key offers"; 01 §2 "A key from a conflicted copy".

At a password unlock a conflicted copy that the session's key does not open is opened with the typed password, if its KDF costs no more than the vault file's (`:997-1013`). `merge_conflict` then keeps the session aside and puts it back only when the merge CHANGED the key (`:1130-1142`, `:1155-1161`). When the copy's header loses, the key stays, nothing is put back, and the copy's items are merged, saved under the session's key and the copy deleted (`:1162-1210`).

Sequence:

1. Someone holds the vault key as it was before a key replacement, and any `vault.bin` from before it. They do not know the master password.
2. The owner replaces the vault key and keeps the master password. The old file's password slot still unwraps the OLD key with the current password, at the same KDF cost, so the bound of M-11 lets it through.
3. With write access to the vault's folder, they open the old file with the old key, add an item, change one and move one to the trash with later stamps, leave the header as it is (key epoch 0, the old slot), and write the result as `<name>.vault/vault 2.bin`.
4. At the next password unlock the copy opens with the typed password. Its header loses (the lower key epoch), so it is not an offer: its content is merged last-write-wins, saved under the new key, and the copy is deleted.

Probe output: `titles=["Bank (hijacked)", "FORGED by old-key holder"] trashed_mail=true copy_exists=false same_key=true offers=0 key_changes=0 errors=0 absorbed=1`, and the file on disk then holds the same under key epoch 1.

Impact: items, field values, trashed items and attachment references chosen by the holder of the old key win and reach every device. Nothing asks the user; the only trace is one "conflict absorbed" event, and the planted file is gone afterwards. No secret is exposed and the key is not taken. Password and PIN values that were replaced stay in each field's history; a trashed item stays in Recently Deleted for its window.

Not affected: a Touch ID unlock (no password is typed, the copy is reported as one that cannot be merged); a key replacement made together with a new master password (the old slot no longer opens with the typed password); the main file, where a file under another key raises the key-mismatch prompt or the "not this Mac's vault" strip first. `vault sync` is affected: it unlocks with the password.

Why it is not in the record: W-b (`PROGRESS.md:390`, section 1 of the 2026-12-22 report) and the review of `bc31ec9` are about the key and header a copy hands over. 01 §2 says a device on the new key adopts old-key material "only if a user unlocks that file with the old password"; here the user unlocks their own vault. `crates/vault-sync/tests/format5_sync.rs:531` pins that such a copy merges and does not look at whose content it is.

Fix: the owner's decision in section 1. With option (a), `merge_conflict` offers instead of merging whenever `opened.local_state_tag() != key_before` and the step is not an explicit one.

### M-14. Search and list sorting fold every item's text on the main thread at each keystroke and refresh

**Reproduced** for the search (A.2); the sort measured in a standalone copy of the comparators; the app path **Traced**. `crates/vault-core/src/search.rs:20-23`, `:37-65`, `:68-82`; `crates/vault-app/src/listing.rs:215-229`, `:257-272`; `crates/vault-app/src/state/session.rs:627-641`, `:701-706`; `crates/vault-app/src/screens/main.rs:283-290`.

- `search` folds (NFKC, then lowercase) every hit's title for the sort key, also for an empty query (`search.rs:78`). For a query, `rank` folds the title of every item and, for each item whose title does not match, its URL hosts, user names, e-mail values, tags and whole Notes values (`:41-63`). Nothing is kept between calls.
- `listing::compute` then sorts. "Recently modified" and "Recently created" call `to_lowercase` on both titles inside the comparator whenever the stamps are equal (`listing.rs:219-229`); every item of one import carries the import time as its `modified_at` (`import.rs:1133`). The trash view does the same (`:267-272`).
- Each change of the search field calls `set_query`, which calls `refresh`, on the main thread with no delay (`screens/main.rs:283-290`, `session.rs:701-706`). Every `vault_changed`, filter change and sort change calls `refresh` too.

Input: an import file. CSV and 1PUX imports are capped at 100,000 items and 64 MiB in all (`import.rs:97-101`); a title or a note has no cap of its own.

Measured on one Mac, optimised builds:

| Vault | Search, one keystroke | List refresh, empty query |
|---|---|---|
| 2,000 items, 2 KiB notes (ordinary) | 50 ms | under 1 ms |
| 5,000 items, 4 KiB notes (ordinary) | 240 ms | 1.4 ms |
| 1,000 items, 60 KiB ASCII notes | 0.68 s | under 1 ms |
| 1,000 items, 60 KiB notes of "Σ" | 1.5 s | under 1 ms |
| 1,000 items, 60 KiB titles of "Σ" | 1.5 s | 1.6 s, before the sort |

| Items with equal stamps | "Recently modified" sort | The same with a cached key |
|---|---|---|
| 1,000 titles of 60 KiB | 53 s | 2.5 s |
| 100,000 titles of 600 bytes | 85 s | 2.5 s |
| 100,000 titles of 64 bytes | 8.0 s | 0.24 s |

Impact: after one hostile import each keystroke in the search field freezes the window for 0.7 to 1.6 s, and with long titles every refresh does. With "Recently modified" or "Recently created" selected, each refresh blocks the main thread for about a minute. The auto-lock tick and the clipboard clear run on that thread and wait. Deleting the imported items ends it. No secret is exposed. The first table also shows the cost with no hostile content: a quarter of a second per keystroke at 5,000 items with ordinary notes.

Why it is not in the record: `search.rs` and `listing.rs` are in the "not read in depth" list of the 2026-12-22 report. M-10 is the tag comparison, M-09 and finding 11 the audit, finding 17 the notes renderer.

Fix: one folded search text and one sort key per item, built once per content version (in `vault_changed`, or off the main thread as the audit is), with the folded length of a title or note bounded; `sort_by_cached_key` in the two "recently" sorts and the trash view.

## 7. Low findings

### L-71. After a vault switch, quit does not wait for work still running for the closed vault

**Reproduced** (A.4, four tests). `crates/vault-app/src/state/lifecycle.rs:37-71` (`close_vault`: `:44` locks, `:64` sets `busy = None`), `:101-120` (`quit`), `:133-149`; `state/locking.rs:232-238`, `:275-314`; `state/rotation.rs:282-289` (`quit_wait`).

`close_vault` clears `busy` after its own `lock` may have started a background save, and while a task may still hold the vault. Quit decides what to wait for from `busy` and from one `lock_task` slot. `locking.rs:15-17` says a vault switch is a no-op while the lock's save runs "(it would stop tracking the save)"; that holds only when the lock came before the switch.

Sequence A (the lock's save):

1. Vault A is unlocked with an unsaved edit and its save is slow (an iCloud download wait, the package lock).
2. ⌘O. `close_vault` locks A, the save starts in the background with `lock_task = Some(A)`, then `busy` is cleared.
3. The user opens and unlocks vault B, edits it and locks it while it is unsaved. `locking.rs:233` puts B's task into the one slot; A's receiver is dropped.
4. Quit finishes B's task only and returns.

Probe: after the switch `busy=None lock_task=true`; when `quit` returned, A's edit was not in `vault.bin` and A's backups folder held no Unsaved copy. The control without step 3 passes: quit finishes A's save. A second probe, with A's package and backups folder read-only, shows that A's result is dropped without quitting too: the toast "Could not save or back up your unsaved changes before locking." never appears, and a password change A's save adopted is not recorded.

Sequence B (a task that holds the vault):

1. The vault has an unsaved edit. The user starts Change Password (or Re-calibrate, Disable Touch ID, the key-mismatch re-entry, the key-offer accept, a restore). The task takes the vault.
2. ⌘O. `close_vault` clears `busy`; the task runs on.
3. Quit. `quit_wait()` reads `busy` and answers "nothing to wait for"; `lock_with` finds no vault and saves nothing.

Probe: `task started: busy=Some(ChangingPassword) quit_wait=Bounded(30s)`, `after the switch: busy=None quit_wait=Nothing task still running=true`, and when `quit` returned the edit was neither in `vault.bin` nor in an Unsaved copy.

Impact: unsaved edits are lost with no notice. Both sequences need unsaved edits (a save that failed or has not run yet: the autosave delay is 2 s), a vault switch, and a quit before the work ends. That is why this is Low and not Medium, as M-12 of the previous review was for one failed save.

Why it is not in the record: no report or decision names `lock_task`. `switch_during_the_save_is_refused_and_quit_finishes_it` (`locking_tests.rs:200`) locks before it switches, so it never reaches the state above. 05 (line 570) says the vault switch keeps unsaved edits "as an Unsaved copy on this Mac".

Fix: keep the work of a closed vault in a list that `quit` finishes (lock tasks and the `background_done` receivers), and decide the quit wait from that list, not from `busy`.

### L-72. The quit wait is shorter than a task that holds an unsaved vault can take

**Traced**; not run. `crates/vault-app/src/state/lifecycle.rs:12` (`BACKGROUND_QUIT_WAIT`, 30 s), `:133-149`; `state/rotation.rs:284-288`; `crates/vault-sync/src/synced.rs:45` (`DOWNLOAD_TIMEOUT`, 30 s); `crates/vault-sync/src/lock.rs:37` (`LOCK_TIMEOUT`, 10 s); `state/locking.rs:289-292`.

A Security task, the key-mismatch re-entry and the key-offer accept hold the vault and save inside the task. Their save can wait 30 s for an iCloud download and 10 s for the package lock, after the password derivation. Quit waits 30 s for such a task (only a key replacement in its last phase gets an unbounded wait), then calls `lock_with(true)`, which finds no vault, and the process ends. The lock's own save, by contrast, is waited for without a limit, and its comment gives "about 40 s plus the write" as the bound.

Impact: with unsaved edits, a stalled save inside the task and a quit in its first seconds, the edits are neither saved nor kept. `key_mismatch.rs:211-213` says a quit during that window "cannot drop them".

Fix: wait without a limit whenever the task holds an unlocked vault that was unsaved when the task began, or have the task write an Unsaved copy before its save.

### L-73. The cleanup after a key taken from a conflicted copy is skipped when the vault is closed or locked during the step

**Traced** by the track and the lead reviewer. `crates/vault-app/src/state/key_mismatch.rs:115` (the accept, closed), `:224-238` (the re-entry, closed), `:239-264` (the re-entry, locked); `state/sync.rs:547-551`.

When the session takes a copy's key, this Mac must remove its Touch ID Keychain item and move its local entries to the new key's tag (`take_copy_key`). The fix of W2 does that when the accept ends unlocked or locked. It is not done:

- when the vault was closed (⌘O) during the accept (`:115` only locks);
- when the vault was closed during the key-mismatch re-entry, which also takes keys from copies (`Adopt::Any`);
- when the re-entry ends locked: `claim_local` moves the entries, but the Keychain item stays and `password_proven()` seals the Touch ID entry over the new header with the old slot. The queued `KeyChangedByConflictCopy` is ignored while locked (`sync.rs:547`).

Impact: fails closed. Touch ID is refused as stale at the next unlock, and where the entries kept the old tag the vault is shown as not this Mac's until "Use this vault on this Mac", which resets the rollback anchor. No secret is exposed.

Fix: run the cleanup in every arm in which the step changed the key, with the vault id and owner captured before the task, and record `key_changed` from the re-entry as the accept does.

### L-74. Eight planted copies take every unlock's password tries

**Reproduced** (A.3). `crates/vault-sync/src/synced/reconcile.rs:1481-1492`, `:1529-1537`; `crates/vault-sync/src/watch.rs:362-364`; `crates/vault-sync/src/synced.rs:934-962`.

A password unlock gives the typed password to the first eight pending copies only (`CANDIDATES_PER_POLL`); the rest are judged by later polls, without it. Copies are taken in path order, and sibling packages named `<name> 2.vault` to `<name> 9.vault` sort before anything inside the package. Eight such packages that hold this vault's id and open with nothing (the vault file with one byte changed) are never deleted and are first at every start. A ninth copy that needs the password, a Mac's edits made under the old key or a key offer, is then reported as "could not merge" at every unlock.

Probe: three fresh handles, each `titles=["A1"] genuine_copy_exists=true errors=9`; without the decoys the same copy merges.

Impact: a copy stays unmerged, and a key offer is never made, for as long as the planted copies exist. It is reported at every unlock and `vault sync` says "not converged", so nothing is lost silently. Someone who can plant them could also delete the genuine copy.

Why it is not in the record: the note left open after W1 to W4 says a second run converges, which assumes the first eight leave. L-67 and W3 are about the size of the maps, not the order.

Fix: do not count a copy whose bytes already failed with these password slots (`password_failed`) against the eight, or take untried copies first.

### L-75. Tags are drawn with bidi, control and invisible characters

**Traced**; not looked at on screen. `crates/vault-app/src/screens/main/detail.rs:920-923` (the tag chips, also in the backup viewer), `screens/main/sidebar.rs:124-131`, `screens/main/list.rs:329-335`.

The three places cut a tag with `text::truncate` or not at all and draw it. Titles, field labels, section names, URL values and attachment names beside them go through `sanitize_label` or `sanitize_line`. A tag comes in through an import as given, up to 256 bytes (`item::tag_fits` checks the length only).

Impact: a tag with U+202E, U+200B or a line break shows reordered, partly hidden or over two lines in the sidebar, the list heading and the item, so one tag can pass for another.

Why it is not in the record: L-68 names titles, URL values and link tooltips. The "Drawn safe" rule of 05 (line 344) does not list tags.

Fix: `text::sanitize_label` at the three sites, and tags added to the rule in 05.

## 8. Informational findings

### I-47. Two more steps skipped when a task ends closed or locked

**Traced.** Same class as L-73; both fail towards a warning.

- Disable Touch ID, then ⌘O before the task returns: the task has removed the Keychain item and the enclave slot, and the closed arm of `security_task` (`state/security.rs:430`) skips `done`, which removes the policy entry (`state/touch_id.rs:898-910`). The next unlock offers Touch ID and it fails.
- A restore that replaces the file and ends locked (`state/backups.rs:189-207`) skips what `restored` does for that outcome (`:370-392`): the local entries are not judged against the restored file's key, the rollback anchor is not reset to it and the lock notice is not cleared. The next unlock, with the backup's password, can then show the stale-file strip for the user's own restore.

### I-48. `vault sync` exits 0 while a merged package is kept waiting for blobs

**Traced** by the track; the lead reviewer read the two sites. `crates/vault-cli/src/main.rs:629` (`SyncEvent::WaitingForBlobs` falls to `_ => {}`), `:1581-1584`. The items of the conflicted package are merged and saved, the package stays because a blob it references is missing on both sides, and the command prints "synced" and exits 0. 00 says "not converged" when a problem was reported. Fix: a line for the event, counted as not converged.

### I-49. A key offer can leave `key_offers()` without a report

**Traced.** `crates/vault-sync/src/synced/reconcile.rs:827-828`, `:927-948`, `:1024-1033`. `open_conflict` removes the offer first and puts it back only at the end. A read that fails in between (the file gone for a moment, a cloud error, a package without `vault.bin`) drops it. When the same bytes are seen again without a password, the copy matches its remembered report and returns silently, so the prompt is gone until the next password unlock. Someone who can do this could delete the copy instead. Fix: drop the sibling report whenever the offer is dropped, so the copy is judged and offered afresh.

### I-50. Damaged copies are pruned by name whatever their version label

**Traced.** `crates/vault-sync/src/backup.rs:1108-1131`, `:1188-1201`. At most five `-damaged` copies are kept, chosen by name and time. A damaged copy labelled 1 to 4, which only the previous build can have left, is deleted once five newer ones exist; each new one costs a writer of the folder one changed byte in `vault.bin` and a save. 03 says a backup labelled 1 to 4 "is never pruned" (line 324) and that at most the newest five damaged copies are kept (line 682). Fix: say in 03 which rule wins, or skip copies whose prefix names another version.

### I-51. Six style lints in the ledger's tests under `--all-targets`

**Tool output.** `cd qa/spec-checks && cargo clippy --all-targets -- -D warnings` fails: `single_element_loop` at `tests/format.rs:724` and `tests/v4_format_1130.rs:487` (loops over versions that the removal of formats 1 to 4 left with one element), `collapsible_if` at `tests/hunt_core_1207.rs:431`, `:436`, `:441`, `needless_range_loop` at `:879`. Without `--all-targets` the command passes. Not a security matter.

### I-52. Notes and leads that were not confirmed

- **Network code in the graph.** No network API is used in the five crates (search for sockets, HTTP clients and the URL-loading system). On macOS the dependency graph of vault-app holds no TLS or HTTP client implementation; it does hold `gpui-pre-http-client` (the trait crate), `http` and, through `smol`, `async-net`. The sentence of 2026-11-26, "no network crate is in the macOS dependency graph", is therefore too strong as worded; its other half, that the shipped binary imports no socket functions, was not checked again (no dist build was made).
- **Leftover copies put back by name.** `discard::recover_leftovers` renames a hidden `.vault N.bin.merged-<hex>` back without reading its label (`discard.rs:284-338`). It never replaces a file and the copy then counts as unreadable, so no rule of 03 §3 is broken.
- **`FileId::still_at`** compares device, inode, size and modification time, not content (`atomic.rs:84-93`). A relabel in place with the time restored, inside the save window, is not seen; that needs a local process, which the threat model excludes.
- **Test gap.** The three unit tests of `SaveBlocked::PasswordUnlockRequired` in `synced.rs` went with the version 1 fixture. `crates/vault-sync/tests/finding_25_residual.rs` and the app's tests still cover the state; whether each of the three cases has a format 5 counterpart was not checked.
- **`vault sync --accept-key`** loops while each round merges at least one offered copy (`vault-cli/src/main.rs`, the `Sync` arm). A writer who keeps planting offers keeps it running; each round needs a copy the password opens.

## 9. Controls verified as correct

The first two groups are the lead reviewer's own reading unless marked. The rest are the tracks' readings, which the lead reviewer did not re-verify item by item.

### Cryptography and format

- `VaultFile::parse` refuses every label other than 5 right after the magic and the ten-byte prefix, before the header length is used (`format.rs:2125-2138`). `Header::from_value` and `from_bytes` refuse another version themselves (`only_format_5`, `:1955-1961`). The module holds no shape of another version.
- Unlock authenticates every record under the item key before its payload is decoded. The manifest AAD binds the item count, the version, the digest of the whole header and the manifest record's unknown keys. Pairs, record hashes, strictly increasing ids and per-record unknown-key digests are compared in that order (`vault.rs:399-525`).
- `crypto.rs` uses RustCrypto only (Argon2id version 0x13, HKDF-SHA256, XChaCha20-Poly1305, HMAC with `verify_slice`) and has no comparison code of its own. Keys are `Zeroizing`; keys, nonces and salts come from `OsRng`.
- The KDF range is checked at parse and at creation: memory at most 1 GiB, at most 16 passes and 64 lanes, at least 8 KiB per lane (`kdf.rs:71-89`).
- An attachment chunk's AAD binds the vault id, the attachment id, the position, the chunk count and the blob layout version. `open` checks the chunk count, trailing bytes and the total length; `seal` consumes its reference, so a key and nonce pair seals once (`attachment.rs:202-286`).
- The pre-scan's `take` and `head` are bounds-checked and refuse reserved head values (`format.rs:1107-1138`).

### Storage and sync

- The accept takes a key only from the bytes offered, and a plain unlock, a restore from locked and every poll take none (`reconcile.rs:1130-1161`, `:1543-1561`, `:1896-1902`; `synced.rs:604-631`, `:774-778`).
- One derivation site for copies, with the cost bound before it; one password unlock derives at most ten times, each at no more than the file's cost (track).
- No write, rename, deletion or pruning acts on a main file labelled other than 5: every write goes through `save_locked`, which reads first, or the restore, which refuses under the lock; the block lifts only for a parsed format 5 file of this vault (track; `reconcile.rs:562-567`).
- A copy that does not parse is reported and left. `discard.rs` unlinks only bytes whose hash equals the merged ones. Retention deletes only snapshots that authenticate under the session's key (track).
- `merge_from` fails only on a vault id mismatch, before any change, so the removed put-back after a failed merge leaves nothing half merged (track).
- `cloud.rs` is the hooks trait, the no-op hooks and a path classifier used for a label; no decision depends on it (track).

### Application

- `browser_url` lets through `http` and `https` only, with an ASCII authority; backslashes, whitespace, control and bidi characters, a bad `%` and a non-numeric port are refused; the host a tooltip shows is the host after the last `@`, the one that is opened (`text.rs:306-456`; the lead reviewer's reading and the track's `NSURL` probe). Every `open_url` goes through it (track).
- A lock, by every trigger, closes item, backup and Settings windows and clears attachments, icons, the QR scan, the edit buffer, reveals, the query, the generator preview, the audit, the Security forms, the key-offer and mismatch state, ordinary toasts, the unlock field and the clipboard (track).
- Background results are dropped or handled as closed or locked through an epoch and a lock counter in `run_bg_timed`; no result is applied to another vault (track). L-71 is about what quit waits for, not about a result applied wrongly.
- `settings.json`, the recents and the window state are read capped, without following links, regular files only; values that set the auto-lock, clipboard and retention times are snapped to allowed ones; writes are 0600 through a temp file and a rename in a 0700 folder; the Touch ID entries are sealed (track).
- The clipboard clear checks its own generation and the pasteboard's change count before clearing, is removed on every path, and a copy left by a crash is cleared at launch. The idle clock counts sleep, ignores a clock set back and locks on a jump forward (track).
- The notes renderer loads no image, shows a block with any HTML as literal text, renders non-web links as text, and gates size, rewrite budget and parse time (track).
- Plaintext output (CSV export, saved decrypted copies, previews) is created exclusive at 0600, stripped of ACLs, quarantined before it is published, and removed on drop and by a sweep that matches exact names (track).
- Icon decoding is bounded by file size, side and `image::Limits`; the QR path checks the magic bytes and header sizes and re-checks the dimensions of the decoded image (track).

### CLI, scripts and dependencies

- Every CLI print of item data goes through `sanitize_line`, which escapes by Unicode category; prompts do not echo; export writes a 0600 exclusive temp and publishes without replacing; `edit` has no editor or temp-file flow (track).
- The generator draws from `OsRng` without modulo bias; TOTP bounds digits to 6 to 8 and the period to 1 to 300 s (track).
- The CLI changes since `224b674`: the older-format line, the key-offer line (terminal-safe) and `--accept-key` (the lead reviewer's reading).
- Entitlements are empty or the three-key template, with the seven entitlements that must never be added named in both files. `Info.plist` registers no URL scheme.
- No dependency changed since `224b674`. `cargo deny` passes; `cargo audit` finds no vulnerability in the three lockfiles.

## 10. Remediation plan

### First

1. M-13 (vault-sync, then the app's prompt wording and the CLI line): after the owner's decision. It changes which copies a plain unlock merges, so it wants a security review, and the probe of A.1 as its regression test.
2. M-14 (vault-core search, vault-app listing): a folded text and a sort key per item, built once per content version; `sort_by_cached_key` in the three sorts. The timing probe of A.2 gives the before figures.
3. L-71 and L-72 (vault-app, one package): the work of a closed vault kept in a list that quit finishes; the quit wait decided from that list; no limit while a task holds an unsaved vault. The four tests of A.4 become the regression tests (three fail today, the control passes).

### Next

- L-73 and I-47 (vault-app): the cleanup and the two skipped steps in the closed and locked arms.
- L-74 and I-49 (vault-sync): the order of password tries; the sibling report dropped with the offer.
- L-75 (vault-app): tags through `sanitize_label`, and the rule in 05.

### Housekeeping

- I-48: a line and the exit code for `WaitingForBlobs` in `vault sync`.
- I-50: one sentence in 03 on damaged copies and version labels.
- I-51: the six lints in the ledger's tests.
- I-52: reword the network sentence where it is next quoted; check a signed build's imports when one exists.
- The probe sources of this review are in the appendix; the scratch folder they were built in is cleaned by the system within days.

## 11. Limits of this review

- Each track read its area once. The lead reviewer re-read the code behind every finding and ran or re-ran every probe, but did not re-verify the tracks' "found correct" lists item by item.
- The lead reviewer read the entry points of `format.rs` and the head of its pre-scan, not the 4,000 lines; the merge and lineage code was not read again, and the merge laws were not re-derived. This review relies on the in-crate laws, the fuzz targets and the four reviews of the removal for them.
- Not read by the vault-sync track: `attachments.rs` beyond the temp pruning, `synced/attachments.rs` beyond `copy_missing_blobs`, the body of `synced/rotate.rs`, `lock.rs`, `event.rs`, the listing internals of `backup.rs`, `Classifier::handle` in `watch.rs`. No mutants were run against the W1 to W4 fixes.
- Not read by the session track beyond the paths of its findings: `state/unlock_restore.rs`, `state/local.rs`, `state/rotation.rs`, `frozen.rs`, `confirm.rs`, `prefs.rs`, the two banner screens, `screens/settings.rs`.
- Not read by the content track: the line scanners of the notes renderer for quadratic cases (their input is capped at 24 KiB), the 1PUX JSON model and the CSV record scanner in full, the editor's per-keystroke work on an item with 10,000 fields, the status item's text and confirm dialogs other than Delete.
- vault-macos, `scripts/` and the fuzz harness were not read (unchanged, or changed only by the removal of old seeds and scenarios).
- The app was not launched. The probes of L-71 ran in a debug test build on gpui's test executor: "the save is slow" is a timer on the test clock, and "the process ends" is the return of `quit`.
- Timings are from one Mac. The search figures of the lead reviewer's probe were taken while the fuzz targets were running on the same machine.
- Fuzzing ran 120 s per target. No dist build was made, so nothing about a signed binary (hardened runtime, imported symbols) was checked.
- The tracks are instances of the same family of models as the builders. They were told to check the record before reporting and the lead reviewer re-read their findings, but shared blind spots are possible.

## Appendix A. Reproductions

Every probe was built outside the repository, in the session's scratch folder, which the system cleans within days. The sources are below in full so that they can become regression tests. Before the vault-sync probes were run again, `diff -rq` of the scratch copy's `crates/vault-sync/src` and `crates/vault-core/src` against the repository's printed nothing.

### A.1 M-13 (and the file of A.3)

A scratch copy of `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml` and `crates/`, with this file added as `crates/vault-sync/tests/probe_track_sync.rs`. Run by the track and again by the lead reviewer:

```
CARGO_TARGET_DIR=<scratch>/probe-target cargo test --offline -p vault-sync --test probe_track_sync -- --nocapture --test-threads=1
```

Output of the first test, the same in both runs:

```
PROBE1 titles=["Bank (hijacked)", "FORGED by old-key holder"] trashed_mail=true copy_exists=false same_key=true offers=0 key_changes=0 errors=0 absorbed=1 key_offers=0 dirty=false
PROBE1 on_disk=["Bank (hijacked)", "FORGED by old-key holder"] epoch=1
```

The forged copy is made with `unlock_with_key` on the file from before the replacement: the old key alone, no password. `same_key=true` says the session kept the new key; `offers=0` and `errors=0` say nothing was offered or reported.

```rust
//! Scratch probe (security scan 2026-12-23, track sync). Not part of the repository.
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use vault_core::{Item, KdfParams, LockedVault, SecretString, UnlockedVault, Uuid};
use vault_sync::{LockOutcome, NoopHooks, SyncEvent, SyncedVault, VAULT_FILE_NAME};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_EVIL: Uuid = Uuid::from_u128(0xE);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}
fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}
fn bin(pkg: &Path) -> PathBuf {
    pkg.join(VAULT_FILE_NAME)
}
fn titles(v: &SyncedVault) -> Vec<String> {
    let mut t: Vec<String> = v.vault().unwrap().items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}
fn settle(v: &mut SyncedVault) {
    v.simulate_signal_overflow_for_tests();
    while v.poll() > 0 {}
}

/// A holder of the PRE-ROTATION vault key (no password) forges content in a copy sealed under
/// that key, keeping the old file's header (lower key epoch, the old password slot verbatim).
/// Planted as a provider conflict copy, it is merged at the next plain password unlock.
#[test]
fn probe_old_key_holder_forges_content_at_a_plain_unlock() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("a").join("test.vault");
    fs::create_dir_all(pkg.join("attachments")).unwrap();
    fs::write(bin(&pkg), UnlockedVault::create(&pw(), KdfParams::for_tests(), DEV_A).serialize()).unwrap();
    let mut a = SyncedVault::open(&pkg, DEV_A, Arc::new(NoopHooks)).unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    a.unlock(&pw()).unwrap();
    a.start_watching().unwrap();
    let t = now();
    let bank = a.edit(|v| v.insert(Item::new("Bank", Uuid::nil(), t), t)).unwrap();
    let mail = a.edit(|v| v.insert(Item::new("Mail", Uuid::nil(), t), t)).unwrap();
    a.save().unwrap();

    // What the attacker holds: the file as it was before the rotation, and its vault key.
    let old_file = fs::read(bin(&pkg)).unwrap();
    let old_key = a.vault().unwrap().export_vault_key();
    let old_tag = a.vault().unwrap().local_state_tag();

    // The owner replaces the vault key, keeping the password, and goes on working.
    a.edit(|v| v.rotate_vault_key(&pw(), now())).unwrap().unwrap();
    a.save().unwrap();
    let rotated = a.vault().unwrap().local_state_tag();
    assert_ne!(rotated, old_tag);
    assert_eq!(a.vault().unwrap().key_epoch(), 1);
    assert!(matches!(a.lock(), LockOutcome::Clean));

    // The forgery: opened with the OLD KEY only (no password), edited, serialised.
    let mut forged = LockedVault::parse(&old_file).unwrap().unlock_with_key(&old_key, DEV_EVIL).unwrap();
    let later = now() + 60_000;
    forged.insert(Item::new("FORGED by old-key holder", Uuid::nil(), later), later);
    forged.update(bank, later, |i| i.title = "Bank (hijacked)".to_owned()).unwrap();
    forged.delete(mail, later).unwrap();
    assert_eq!(forged.key_epoch(), 0);
    let copy = pkg.join("vault 2.bin");
    let tmp = pkg.join(".copy.tmp");
    fs::write(&tmp, forged.serialize()).unwrap();
    fs::rename(&tmp, &copy).unwrap();
    drop(forged);

    settle(&mut a);
    let events = a.subscribe();
    a.unlock(&pw()).unwrap();
    settle(&mut a);
    let ev: Vec<SyncEvent> = events.try_iter().collect();
    let offers = ev.iter().filter(|e| matches!(e, SyncEvent::KeyOfferedByConflictCopy(_))).count();
    let key_changes = ev.iter().filter(|e| **e == SyncEvent::KeyChangedByConflictCopy).count();
    let errors = ev.iter().filter(|e| matches!(e, SyncEvent::Error(_) | SyncEvent::UnreadableConflict(_))).count();
    let absorbed = ev.iter().filter(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })).count();
    println!(
        "PROBE1 titles={:?} trashed_mail={} copy_exists={} same_key={} offers={} key_changes={} errors={} absorbed={} key_offers={} dirty={}",
        titles(&a),
        a.vault().unwrap().get(mail).is_none_or(|i| i.is_deleted()),
        copy.exists(),
        a.vault().unwrap().local_state_tag() == rotated,
        offers, key_changes, errors, absorbed,
        a.key_offers().len(),
        a.is_dirty(),
    );
    // The file on disk now carries the forged content under the NEW key.
    let disk = LockedVault::parse(&fs::read(bin(&pkg)).unwrap()).unwrap().unlock(&pw()).unwrap();
    let mut on_disk: Vec<String> = disk.items().map(|i| i.title.clone()).collect();
    on_disk.sort();
    println!("PROBE1 on_disk={on_disk:?} epoch={}", disk.key_epoch());
}

/// Eight planted same-id copies that nothing opens, named to sort before a genuine copy that
/// needs the typed password, take the eight password slots of every unlock of a fresh handle.
#[test]
fn probe_eight_decoys_starve_a_copy_that_needs_the_password() {
    let dir = tempfile::tempdir().unwrap();
    let pkg = dir.path().join("a").join("test.vault");
    fs::create_dir_all(pkg.join("attachments")).unwrap();
    fs::write(bin(&pkg), UnlockedVault::create(&pw(), KdfParams::for_tests(), DEV_A).serialize()).unwrap();
    let mut a = SyncedVault::open(&pkg, DEV_A, Arc::new(NoopHooks)).unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    a.unlock(&pw()).unwrap();
    let t = now();
    a.edit(|v| v.insert(Item::new("A1", Uuid::nil(), t), t)).unwrap();
    a.save().unwrap();
    // B: another Mac still on the old key, with an edit of its own.
    let shared = fs::read(bin(&pkg)).unwrap();
    let mut b = LockedVault::parse(&shared).unwrap().unlock(&pw()).unwrap();
    b.set_device_id(Uuid::from_u128(0xB));
    let t = now();
    b.insert(Item::new("B1 (genuine, old key)", Uuid::nil(), t), t);
    let genuine = b.serialize();
    // A rotates and locks.
    a.edit(|v| v.rotate_vault_key(&pw(), now())).unwrap().unwrap();
    a.save().unwrap();
    assert!(matches!(a.lock(), LockOutcome::Clean));
    drop(a);

    // Planted: A's own file with one flipped byte, as eight numbered sibling packages.
    let mut decoy = fs::read(bin(&pkg)).unwrap();
    let last = decoy.len() - 1;
    decoy[last] ^= 1;
    for n in 2..=9 {
        let d = dir.path().join("a").join(format!("test {n}.vault"));
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join(VAULT_FILE_NAME), &decoy).unwrap();
    }
    let copy = pkg.join("vault 2.bin");
    fs::write(&copy, &genuine).unwrap();

    for round in 1..=3 {
        // A fresh handle each round: an app start, or one `vault sync` run.
        let mut a = SyncedVault::open(&pkg, DEV_A, Arc::new(NoopHooks)).unwrap();
        a.set_backups_dir(Some(dir.path().join("local-a")));
        let events = a.subscribe();
        a.start_watching().unwrap();
        while a.poll() > 0 {}
        a.unlock(&pw()).unwrap();
        while a.poll() > 0 {}
        let errors = events.try_iter().filter(|e| matches!(e, SyncEvent::Error(_))).count();
        println!(
            "PROBE2 round={round} titles={:?} genuine_copy_exists={} errors={errors} over_cap={}",
            titles(&a), copy.exists(), a.candidates_over_cap()
        );
        let _ = a.lock();
    }
    // Control: without the decoys the same copy is merged at the unlock.
    for n in 2..=9 {
        fs::remove_dir_all(dir.path().join("a").join(format!("test {n}.vault"))).unwrap();
    }
    let mut a = SyncedVault::open(&pkg, DEV_A, Arc::new(NoopHooks)).unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    a.start_watching().unwrap();
    while a.poll() > 0 {}
    a.unlock(&pw()).unwrap();
    while a.poll() > 0 {}
    println!("PROBE2 control titles={:?} genuine_copy_exists={}", titles(&a), copy.exists());
}
```

### A.2 M-14

The lead reviewer's probe of the real `vault_core::search`, a crate of one file with a path dependency on `crates/vault-core`, built with `cargo +1.99.1 build --release` (`opt-level = 3`):

```rust
use std::time::Instant;
use vault_core::{Field, FieldKind, Item, KdfParams, Query, SecretString, UnlockedVault, Uuid, search};

fn bench(label: &str, n: usize, title: &dyn Fn(usize) -> String, note: &str) {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&SecretString::new("pw".into()), KdfParams::for_tests(), dev);
    for i in 0..n {
        let mut it = Item::new(title(i), dev, 1);
        it.fields.push(Field::new("notes", FieldKind::Notes, SecretString::new(note.to_owned()), 1));
        v.try_insert(it, 1).unwrap();
    }
    for q in ["", "x", "xy"] {
        let t = Instant::now();
        let hits = search(&v, &Query { text: q, tag: None, favorites_only: false });
        println!("{label}: items={n} note={}B query={q:?} hits={} took {:?}", note.len(), hits.len(), t.elapsed());
    }
}

fn main() {
    let plain = |i: usize| format!("item {i}");
    // Ordinary vaults: what a keystroke costs with no hostile content.
    bench("ordinary", 500, &plain, &"lorem ipsum dolor sit amet ".repeat(40));      // ~1 KiB notes
    bench("ordinary", 2000, &plain, &"lorem ipsum dolor sit amet ".repeat(80));     // ~2 KiB notes
    bench("ordinary", 5000, &plain, &"lorem ipsum dolor sit amet ".repeat(160));    // ~4 KiB notes
    // Hostile import: long notes, then long titles.
    bench("hostile ascii notes", 1000, &plain, &"a".repeat(60 * 1024));
    bench("hostile sigma notes", 1000, &plain, &"\u{3a3}".repeat(30 * 1024));
    let long = |i: usize| format!("{}{i}", "\u{3a3}".repeat(30 * 1024));
    bench("hostile sigma titles", 1000, &long, "n");
}
```

Output:

```
ordinary: items=500 note=1080B query="" hits=500 took 155.917µs
ordinary: items=500 note=1080B query="x" hits=0 took 6.388792ms
ordinary: items=500 note=1080B query="xy" hits=0 took 6.341375ms
ordinary: items=2000 note=2160B query="" hits=2000 took 545.708µs
ordinary: items=2000 note=2160B query="x" hits=0 took 49.658792ms
ordinary: items=2000 note=2160B query="xy" hits=0 took 49.329542ms
ordinary: items=5000 note=4320B query="" hits=5000 took 1.38ms
ordinary: items=5000 note=4320B query="x" hits=0 took 240.836583ms
ordinary: items=5000 note=4320B query="xy" hits=0 took 243.091167ms
hostile ascii notes: items=1000 note=61440B query="" hits=1000 took 226.833µs
hostile ascii notes: items=1000 note=61440B query="x" hits=0 took 677.0065ms
hostile ascii notes: items=1000 note=61440B query="xy" hits=0 took 671.3745ms
hostile sigma notes: items=1000 note=61440B query="" hits=1000 took 226.666µs
hostile sigma notes: items=1000 note=61440B query="x" hits=0 took 1.529639458s
hostile sigma notes: items=1000 note=61440B query="xy" hits=0 took 1.553072375s
hostile sigma titles: items=1000 note=1B query="" hits=1000 took 1.562344833s
hostile sigma titles: items=1000 note=1B query="x" hits=0 took 1.539832042s
hostile sigma titles: items=1000 note=1B query="xy" hits=0 took 1.548071959s
```

The content track's own probe of the same function gave 735 ms, 1.68 s and 2.04 s for the three hostile cases, and its run of the real `import_csv` accepted a row with a 60,000-byte note.

The list comparators, as a standalone copy of `listing.rs:219-223` and of the cached form, built with `rustc -O` (the content track's file; run again by the lead reviewer):

```rust
use std::time::Instant;
struct It { title: String, m: u64 }
fn run(n: usize, len: usize) {
    let items: Vec<It> = (0..n).map(|i| {
        let mut t = "\u{3a3}".repeat((len - 8)/2); t.push_str(&format!("{:08}", (i * 7919) % n)); It { title: t, m: 5 }
    }).collect();
    let mut hits: Vec<&It> = items.iter().collect();
    let t0 = Instant::now();
    hits.sort_by(|a, b| b.m.cmp(&a.m).then_with(|| a.title.to_lowercase().cmp(&b.title.to_lowercase())));
    let d1 = t0.elapsed();
    let mut hits2: Vec<&It> = items.iter().collect();
    let t1 = Instant::now();
    hits2.sort_by_cached_key(|i| i.title.to_lowercase());
    println!("n={n} len={len}: sort_by+to_lowercase {:?}, cached_key {:?}", d1, t1.elapsed());
}
fn main() { run(1000, 60*1024); run(100_000, 600); run(100_000, 64); }
```

Output of the lead reviewer's run (the track's own run gave 74.43 s and 2.78 s for the first line):

```
n=1000 len=61440: sort_by+to_lowercase 53.210985s, cached_key 2.529446375s
n=100000 len=600: sort_by+to_lowercase 84.950582583s, cached_key 2.522754666s
n=100000 len=64: sort_by+to_lowercase 8.000261459s, cached_key 236.859375ms
```

### A.3 L-74

The second test of the file in A.1. Output, the same in both runs:

```
PROBE2 round=1 titles=["A1"] genuine_copy_exists=true errors=9 over_cap=false
PROBE2 round=2 titles=["A1"] genuine_copy_exists=true errors=9 over_cap=false
PROBE2 round=3 titles=["A1"] genuine_copy_exists=true errors=9 over_cap=false
PROBE2 control titles=["A1", "B1 (genuine, old key)"] genuine_copy_exists=false
```

### A.4 L-71

A scratch copy of the workspace with the text below appended to `crates/vault-app/src/state/locking_tests.rs`; it uses that file's own helpers (`unlocked_with_an_edit`, `titles_on_disk`, `secret`, `PW`, `SLOW`). Run by the lead reviewer:

```
cargo test -p vault-app probe_s1 -- --nocapture --test-threads=1
cargo test -p vault-app probe_s2 -- --nocapture --test-threads=1
```

Result: the control passes; the other three tests fail on their last assertion, which states what should hold. In the output "S-1" is sequence A of L-71 and "S-2" is sequence B. The one file listed in the backups folder is the first snapshot, taken at the unlock before the edit; it is not an Unsaved copy and does not hold the edit.

```
PROBE S-1 after the switch: busy=None lock_task=true screen=Choose
PROBE S-1 vault B: locked=false busy=None lock_task=true path=Some("o.vault")
PROBE S-1 when quit returned: A's edit on disk=false; Unsaved copies=[]; all files in A's backups folder=["t-2026-12-23T22-06-53Z.vault.bin"]

PROBE S-1b toast before A's work=None after=None; A's edit on disk=false; kept=["t-2026-12-23T22-06-53Z.vault.bin"]
assertion `left == right` failed: vault A lost its unsaved edit and nothing said so
  left: None
 right: Some("Could not save or back up your unsaved changes before locking.")

PROBE S-2 task started: busy=Some(ChangingPassword) vault_in_state=false quit_wait=Bounded(30s)
PROBE S-2 after the switch: busy=None quit_wait=Nothing task still running=true
PROBE S-2 when quit returned: the edit on disk=false; Unsaved copies=[]; all files=["t-2026-12-23T22-07-40Z.vault.bin"]

test result: FAILED. 1 passed; 2 failed (probe_s1)
test result: FAILED. 0 passed; 1 failed (probe_s2)
```

```rust
// ---------------------------------------------------------------------------------------------
// PROBES (security scan 2026-12-23). Scratch copy only; not part of the repository.
// ---------------------------------------------------------------------------------------------

fn probe_other_vault(dir: &Path) -> PathBuf {
    let other_path = dir.join("o.vault");
    drop(
        SyncedVault::create(
            &other_path,
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap(),
    );
    other_path
}

fn probe_files_in(dir: &Option<PathBuf>) -> Vec<String> {
    dir.as_ref()
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|r| {
            r.filter_map(|e| e.ok())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default()
}

/// PROBE S-1 (quit): a vault switch from an UNLOCKED dirty vault starts the lock's save and
/// then clears `busy`, so only the single `lock_task` slot tracks it. Locking a second dirty
/// vault overwrites the slot; quit then finishes the second vault's task only.
#[gpui::test]
fn probe_s1_quit_after_a_second_lock_leaves_the_first_vaults_edit(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    let backups_a = state.read_with(cx, |s, _| s.vault.as_ref().unwrap().backups_vault_dir());
    let other = tempfile::tempdir().unwrap();
    let other_path = probe_other_vault(other.path());
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW; // vault A's save is slow
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        eprintln!(
            "PROBE S-1 after the switch: busy={:?} lock_task={} screen={:?}",
            s.busy,
            s.lock_task.is_some(),
            s.screen
        );
        assert!(s.busy.is_none(), "close_vault cleared busy");
        assert!(s.lock_task.is_some(), "vault A's save is pending");
        s.fake_work_time = Duration::ZERO;
        s.open_vault(other_path.clone(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        eprintln!(
            "PROBE S-1 vault B: locked={} busy={:?} lock_task={} path={:?}",
            s.locked,
            s.busy,
            s.lock_task.is_some(),
            s.vault_path.as_ref().and_then(|p| p.file_name())
        );
        assert!(!s.locked, "vault B is unlocked while vault A's save is pending");
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("B edit", device, 1), 1))
            .unwrap();
        s.vault_changed();
        s.lock(cx); // B is dirty: its lock task takes the one slot
        s.quit(cx); // the process would end when this returns
    });
    let on_disk = titles_on_disk(&path).contains(&"Edited".to_owned());
    let files = probe_files_in(&backups_a);
    let kept: Vec<&String> = files.iter().filter(|n| n.contains("unsaved")).collect();
    eprintln!("PROBE S-1 when quit returned: A's edit on disk={on_disk}; Unsaved copies={kept:?}; all files in A's backups folder={files:?}");
    assert!(
        on_disk || !kept.is_empty(),
        "vault A's unsaved edit is neither in vault.bin nor in an Unsaved copy when quit returns"
    );
}

/// PROBE S-1 (no quit): vault A can neither save nor keep a copy; its lock task's result
/// (the danger toast) is dropped once vault B's lock took the slot.
#[gpui::test]
fn probe_s1_a_second_lock_drops_the_first_vaults_lock_report(cx: &mut TestAppContext) {
    use std::os::unix::fs::PermissionsExt as _;
    let mode =
        |p: &Path, m| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    let backups = state.read_with(cx, |s, _| {
        s.vault.as_ref().unwrap().backups_vault_dir().unwrap()
    });
    std::fs::create_dir_all(&backups).unwrap();
    mode(&path, 0o500);
    mode(&backups, 0o500);
    let other = tempfile::tempdir().unwrap();
    let other_path = probe_other_vault(other.path());
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW;
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        s.fake_work_time = Duration::ZERO;
        s.open_vault(other_path.clone(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(!s.locked);
        let vault = s.vault.as_mut().unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("B edit", device, 1), 1))
            .unwrap();
        s.vault_changed();
        s.lock(cx);
    });
    cx.run_until_parked();
    let before = state.read_with(cx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()));
    cx.executor().advance_clock(SLOW);
    cx.run_until_parked();
    mode(&backups, 0o700);
    mode(&path, 0o700);
    let after = state.read_with(cx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()));
    let on_disk = titles_on_disk(&path).contains(&"Edited".to_owned());
    let kept = probe_files_in(&Some(backups.clone()));
    eprintln!("PROBE S-1b toast before A's work={before:?} after={after:?}; A's edit on disk={on_disk}; kept={kept:?}");
    assert_eq!(
        after.as_deref(),
        Some(LOCK_LOST),
        "vault A lost its unsaved edit and nothing said so"
    );
}

/// CONTROL for the two probes: the same switch WITHOUT a second lock. Quit finishes vault
/// A's save (expected to pass).
#[gpui::test]
fn probe_s1_control_quit_without_a_second_lock_saves_the_first_vault(cx: &mut TestAppContext) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    let other = tempfile::tempdir().unwrap();
    let other_path = probe_other_vault(other.path());
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW;
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        s.fake_work_time = Duration::ZERO;
        s.open_vault(other_path.clone(), cx);
    });
    cx.run_until_parked();
    state.update(cx, |s, cx| s.unlock(secret(PW), cx));
    cx.run_until_parked();
    state.update(cx, |s, cx| {
        assert!(!s.locked);
        s.quit(cx);
    });
    assert!(titles_on_disk(&path).contains(&"Edited".to_owned()));
}

/// PROBE S-2 (variant): a vault switch while a Security task holds a dirty vault clears
/// `busy`; quit then waits for nothing (`quit_wait` reads `busy`) and returns while the task
/// still holds the only copy of the unsaved edit.
#[gpui::test]
fn probe_s2_quit_after_a_switch_does_not_wait_for_the_task_holding_the_vault(
    cx: &mut TestAppContext,
) {
    let dir = tempfile::tempdir().unwrap();
    let (state, path) = unlocked_with_an_edit(dir.path(), cx);
    let backups_a = state.read_with(cx, |s, _| s.vault.as_ref().unwrap().backups_vault_dir());
    state.update(cx, |s, cx| {
        s.fake_work_time = SLOW; // Argon2, or a save that waits for iCloud
        s.change_master_password(secret(PW), secret("new pw"), secret("new pw"), cx);
        eprintln!(
            "PROBE S-2 task started: busy={:?} vault_in_state={} quit_wait={:?}",
            s.busy,
            s.vault.is_some(),
            s.quit_wait()
        );
        assert_eq!(s.busy, Some(Busy::ChangingPassword));
        assert!(s.vault.is_none(), "the task holds the vault");
        s.switch_vault(crate::state::ChooseIntent::Home, cx);
        eprintln!(
            "PROBE S-2 after the switch: busy={:?} quit_wait={:?} task still running={}",
            s.busy,
            s.quit_wait(),
            s.background_done.is_some()
        );
        s.quit(cx); // the process would end when this returns
    });
    let on_disk = titles_on_disk(&path).contains(&"Edited".to_owned());
    let files = probe_files_in(&backups_a);
    let kept: Vec<&String> = files.iter().filter(|n| n.contains("unsaved")).collect();
    eprintln!("PROBE S-2 when quit returned: the edit on disk={on_disk}; Unsaved copies={kept:?}; all files={files:?}");
    assert!(
        on_disk || !kept.is_empty(),
        "the unsaved edit is neither in vault.bin nor in an Unsaved copy when quit returns"
    );
}
```
