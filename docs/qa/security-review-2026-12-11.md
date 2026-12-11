# The Vault: security review (scan of the changes since 2026-12-05)

| | |
|---|---|
| **Date** | 2026-12-11 |
| **Commit reviewed** | `c259919` (branch `main`, clean tree before and after). Line numbers are this commit's |
| **Previous reviews** | `docs/qa/security-review-2026-12-05.md`, a whole-tree static scan of `fcd741d` (findings numbered 1 to 82), and `docs/qa/security-review-2026-12-04.md` (ids L-47…, I-27…). Since `fcd741d`: 10 commits, about 16,300 lines added and 1,350 removed in `crates/` outside test files |
| **Scope** | The changes since `fcd741d`: all five crates, the release and two-Mac scripts, the dependency manifests and policy, and the fuzz targets. Files unchanged since `fcd741d` were not re-read |
| **Method** | Two jobs per track: try to break each fix made for the 2026-12-05 scan, then look for new defects in the new code. Four parallel source-review tracks with reproductions built outside the repository; the lead reviewer's own pass over `vault-macos`, `vault-cli`, the scripts and the dependencies, with black-box probes of the built CLI; the lead reviewer re-ran or re-read every finding rated Low or above; baseline of tests, lints, the spec-check ledger, `cargo deny`, `cargo audit`, all nine fuzz targets and property tests at 2,000 cases |
| **Prepared by** | Claude Code (AI review). This is not an independent professional audit and does not replace one |
| **Finding ids** | Continue the earlier numbering: M-09 and M-10, L-57 to L-63, I-38 to I-42. A bare number ("finding 46") is a finding of the 2026-12-05 scan |

## 1. Verdict

**Again no way was found for someone without the vault key to read secrets or forge vault content.** No Critical or High finding. The new cryptographic code, the slot drop at password unlock, the key-direction rule for restore, the folder and file checks, and the plaintext-output handling held against everything tried.

The five fix waves did what they set out to do: of the fixes attacked, two are incomplete and the rest hold, some with a residual listed here. The two incomplete ones are both the same kind of defect the waves were fixing, a stall of the app's main thread after a hostile 1Password import, reintroduced by the fix itself or by its follow-up.

| Severity | New | Nature |
|---|---|---|
| Critical | 0 | |
| High | 0 | |
| Medium | 2 | Both availability only: the main thread stalls for about a second per change (M-09) or per sidebar redraw (M-10) after a hostile 1PUX import. No secret is exposed and deleting the imported items ends it |
| Low | 7 | A newer password lost in a merge under a narrow condition; the Touch ID policy seal written over a header this Mac never proved; two residuals in conflict and restore handling; hardening of "Save decrypted copy"; two residuals of earlier fixes |
| Informational | 5 | One unverified risk that needs two Macs on iCloud Drive (Medium if it is confirmed); yanked `serde` releases in the lockfiles; fuzz coverage gaps; residuals; spec text |

Fixes of the 2026-12-05 scan, by outcome (section 3 has the table):

| Outcome | Findings |
|---|---|
| Holds | 4, 7, 14, 15, 18, 19, 20, 21, 22 (sync side), 24, 25, 26, 27, 29, 30, 32, 33, 34, 35, 36, 37, 38, 40, 41, 46b, 48, 50, 51, 53, 55, 56, 58, 59, 60, 61, 63, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 79, 80, 81, and L-47, L-53, L-54 of the 2026-12-04 review |
| Holds, with a residual listed in this report | 3 (L-59), 6 (L-63), 12, 62 and 64 (L-57), 13, 17, 31, 39, 43 (I-41), 23 (I-38), 42 (L-60), 46 (L-58), 54 (L-61), 77 (L-62), L-55 (I-41) |
| Incomplete | 11 (M-09), 45 (M-10) |
| Narrowed, not closed | M-03 with 16, 78 and 52 (section 7, I-28 follow-up) |
| Accepted before, unchanged | 1, 10, 47, 82 |
| Not re-assessed | 2, 5, 8, 9, 22 (app side), 28, 44, 49, 52 (Keychain side), 57 |

### The five things to do first

1. **M-09: the password audit's planning pass is quadratic in password fields per item, on the main thread, at every vault change.** A 1PUX file with 26 items of 10,000 concealed fields each is accepted by the importer. After that every edit, merge and unlock costs about one second on the main thread, where the lock timer and the clipboard clear also run. Reproduced with the real importer and a copy of the planning function. The fix is a set in place of a list scan.
2. **M-10: comparing a tag that contains "Σ" lowercases the whole tag.** One imported tag of 8 MiB of "Σ" costs about 0.9 seconds per redraw of the sidebar while the Tags section is open. The per-call cost is measured; the effect in the running app is read from code, not run.
3. **L-58: a newer password can be lost on every device in one merge.** The merge records the losing value of a conflict in the item's history, then cuts the history to the 10 newest entries, and the loser is ranked by when it was written. If the other device made ten later history entries on that item, the losing password is kept nowhere. Reproduced, including the case where the field goes back to the old password. It needs no attacker.
4. **L-57: the Touch ID policy seal can be written over a header this Mac never proved.** In four code paths the seal is made after a merge has already adopted another Mac's password change. From then on only an unauthenticated mark in `settings.json` still asks for the new password.
5. **I-38: check the package-folder identity rule on two Macs with iCloud Drive.** The rule added on 2026-12-07 refuses every write when the package folder's inode changes. If iCloud replaces the whole package folder when a remote change arrives, the receiving Mac stops saving until the vault is reopened. Nothing in this review could confirm or rule that out, and the rule has not been run against any real provider since it was added.

### What has not been verified

- **The GUI was not driven.** Every `vault-app` finding is from code, from probes that run copied source, or from the libraries underneath. The `vault-app` tests were run; the app was not.
- **Touch ID, the Keychain and the Secure Enclave on hardware**, and any signed or notarised build.
- **A real iCloud or Dropbox folder and two real devices** (see I-38).
- **Files unchanged since `fcd741d`**, including `vault-macos`' biometric and Keychain code and `vault-core`'s `restore.rs`, which were read only where a fix touches them.
- **The app-side effect of M-10** and the Gatekeeper behaviour behind L-61.

## 2. Scope and method

### What changed since the previous scan

Ten commits landed between `fcd741d` and `c259919`: the remaining fixes of the 2026-12-04 review with restore from the unlock screen, five waves (A to E) for the 2026-12-05 scan, one bug-hunt fix and one hardening commit. The largest pieces are the bounded note renderer, the background password audit, the conflict-loser rule for password history, backup retention and restore rules, the conflict-backlog bounds, the package-folder identity check, one helper for opening files the user picked, ACL stripping on plaintext output, the app's own save panel, and a MAC over the Touch ID policy entry.

The adversary table and the severity scale are those of the 2026-11-26 report (section 2 there):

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
| Core: `vault-core` | Every changed source file (`vault.rs`, `vault/merge.rs`, `vault/merge/oracle.rs`, `format.rs`, `crypto.rs`, `import.rs`, `import/model.rs`, `item.rs`, `export.rs`, `error.rs`), specs 01, 02 and 03 §5, the three core fuzz targets | Five probe binaries in a scratch crate, among them a simulation of 83,000 random two- and three-device merge schedules |
| Sync: `vault-sync` | Every changed source file, spec 03 | Two throwaway integration tests against the real crate |
| App, session layer | Lock, unlock, Touch ID, the clipboard record and timers, the per-Mac settings files, restore from the unlock screen | Code read only |
| App, content handling | Import and export, plaintext files, attachments and picked files, the note renderer, the password audit, the item and backup views | Two probes: one runs copied source against the real `vault-core` importer, one runs the copied file-name sanitiser |
| Lead reviewer | `vault-macos` (`acl.rs`, `icloud.rs`, `panel.rs`, `pasteboard.rs`, `qr.rs`, `device.rs`), `vault-cli`, `scripts/package.sh`, `scripts/two-mac/run.sh`, the manifests, lockfiles and `deny.toml`, secrets in tracked files and history | Nine black-box probes of the built CLI; one library probe for L-57; re-runs of the tracks' reproductions |

Each finding is marked **Reproduced** (run at least twice with the same output), **Traced** (followed in code, not run) or **Plausible** (needs a runtime or hardware check). A dagger (†) means the lead reviewer re-ran the track's reproduction and got the same result.

### Baseline at `c259919`

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | Exit 0 (only the third-party `block v0.1.6` future-incompatibility notice) |
| `cargo nextest run --workspace --exclude vault-app --exclude vault-macos` | 1,407 passed, 18 skipped |
| `cargo nextest run -p vault-core --features sync` | 758 passed, 16 skipped |
| `cargo test -p vault-app` | 1,076 passed, 2 ignored |
| `VAULT_SKIP_GUI_TESTS=1 cargo test -p vault-macos` | 93 passed, 5 ignored (the three window-showing tests skipped their GUI part) |
| Spec-check ledger (`qa/spec-checks`) | 560 passed; CLI script 239 passed |
| `bash scripts/tests/scan_1205_e7.sh` | All passed |
| Property tests, `VAULT_PROPTEST_CASES=2000` | `merge_props` 18, `record_keys_props` 1, `restore` 54, `serialized_len` 9: all passed |
| Fuzzing, 120 s per target | All nine targets clean, 3.54 million executions in total, no crash, no artifact |
| `cargo deny check` | advisories, bans, licenses, sources all ok |
| `cargo audit` | No vulnerability in the root, `qa/spec-checks` or `fuzz`. Root: 9 unmaintained warnings (`chrono`, `instant`, `paste`, `rustls-pemfile`, `rustybuzz`, `ttf-parser`, `zbus_names`, `zvariant`, `zvariant_derive`) and 4 yanked crates (I-39) |
| Dependencies since `fcd741d` | `serde_json` 1.0.154 → 1.0.157 and nothing else in `Cargo.lock`; `blake3`, `ciborium`, `markdown` and `hmac` became direct dependencies of crates that already had them in the graph |
| Secrets in tracked files and history | None found (pattern search; no dedicated scanner is installed) |
| `unsafe` | Only in `vault-macos`. `vault-core` and `vault-sync` carry `#![forbid(unsafe_code)]`. The new blocks (`acl.rs`, `icloud.rs`, `panel.rs`, `pasteboard.rs`) each have a `SAFETY` comment, and their declared signatures and constants match the macOS SDK |
| Repository after the scan | Unmodified apart from this report and a checkpoint entry in `PROGRESS.md` |

## 3. Status of the previous findings

Verdicts are from this review's attempts to bypass each fix, not from `PROGRESS.md`. "Run" means a reproduction or probe was executed; "read" means code only.

| Finding | Verdict now | Evidence and residual |
|---|---|---|
| 3 | Holds with residual | Run: a corrupt blob of ours is moved aside and the conflict package's copy published. A directory at the blob's path is not covered: **L-59** |
| 4, 82 | Holds; 82 accepted as before | Read: retention and the hourly rule count only snapshots that authenticate under the session key; nothing is pruned while locked |
| 6 | Holds with residual | Read: new imports clamp history times. A vault that already holds a `u64::MAX` stamp stays stuck: **L-63** |
| 7, 19, 21, 36, 66 | Holds | Read: lists keyed and capped at 256 with a rescan, 8 copies per unlock, one directory listing per pass. A readable genuine copy is always queued again, so the caps delay it and never hide it |
| 11 | **Incomplete** | The scoring moved off the main thread, and the new planning pass that stayed on it is quadratic per item: **M-09** |
| 12, 62, 64 | Holds with residual | Read: the header comparison after a Touch ID unlock, the subscription before the lock's save, and the handling of queued events at quit. Residual: **L-57** |
| 13 | Holds with residual | Run (core): `serialized_len_with` equals the real length for a 10,001-field insert. Read (app): the import is refused whole. "Copy to current vault" has no such check (I-41) |
| 15, 79 | Holds | Read: a snapshot is deleted only when merging it into every keeper changes nothing |
| 16, 52, 78, M-03 | **Narrowed, not closed** | Section 7, "M-03 after the seal" |
| 17 | Holds with residual | Read: every vault note goes through the bounded renderer; lock clears the cache and the waiting jobs. A parse already running keeps its copy of the note until it returns (I-41). Parse and layout times were not measured |
| 18, 26, 73, 74 | Holds | Run by the sync track and by the lead reviewer through the CLI: a FIFO, a symlink, `/dev/zero` and a directory are refused at once; a file over the cap is refused before anything is read |
| 20, 22 (sync side) | Holds | Read: a manual backup must open with the session key; the unlock-screen restore keeps the file it replaces |
| 23 | Holds with residual | Read: no write into the package was found that skips the identity check. Whether the check suits iCloud is open: **I-38** |
| 24, 29, 33, 58 | Holds | Read (app) and run (CLI, lead): every copy of a secret goes through the concealed clipboard path; a card number prints as `•••• •••• •••• 1234`; the card rule can only mask a kind that is visible anyway |
| 25 | Holds | Run: planted enclave, recovery and password slots in a format 1 fixture are gone after a password unlock, the saved header has one slot and reopens. No path drops the slot the unlock came through |
| 27, 65 | Holds | Read (lead): the iCloud pin and the QR read open without following a link, non-blocking, regular files only; the pin thread turns off materialisation of evicted files and skips the tick if it cannot |
| 30, 41 | Holds | Read: both unlock-card fields and the restore password are cleared on every trigger, also with lock-on-sleep off. No buffer was found that a later Return submits |
| 31 | Holds with residual | Read: results are applied only for the same session; the cancel flag is replaced at every lock. The export is one `write_all` (I-41) |
| 32, 34, 70 | Holds | Read: a typed card number outside the card rule becomes a PIN, a password-typed username becomes a password, the list subtitle and CSV columns skip sensitive kinds |
| 35 | Holds | Run (lead): a field created by `--set-env` is masked in `get`; `--set` plus `--set-env` on one field is refused |
| 37 | Holds | Read: one map update per field at parse |
| 38 | Holds | Read: the identity check returns without reading when the recorded size is over the cap |
| 39 | Holds with residual | Run: merging a 10,001-field item takes about 2 ms. `update` still scans by id per field, about 110 ms per call at 10,000 fields (I-41) |
| 40, 81 | Holds | Run (lead, CLI): in a folder whose ACL has an inheritable allow entry, a control file inherits the entry while `export` and `attach get` produce mode 0600 files with no ACL, also with `--force` over an existing file. Read (app): both plaintext outputs strip the ACL before the first byte |
| 42 | Holds with residual | Read: the verbatim path binds its write to the file it examined. The restamp path has a window: **L-60** |
| 43 | Holds with residual | Read: reveal and copy re-find the entry by hash. The render-side revision depends on every in-memory merge site bumping a counter (I-41) |
| 45 | **Incomplete** | Tag counting is linear now, but the final-sigma follow-up in `tag_matches` made a single comparison cost the whole tag: **M-10** |
| 46 | Holds with residual | Run: 60,000 random schedules with sets, renames, history deletions and merges lost no value that was never deleted, and all converged. Residual: **L-58** |
| 46b | Holds | Run: 23,000 further schedules with tied stamps and backward clocks: none lost, all converged |
| 47 | Holds (accepted) | Read: old blobs are deleted only after a durable save. The spec sentence about ENOSYS is wrong (I-42) |
| 48, 67, 75 | Holds | Read: one-time-code fields parsed once per version and refused over 4 KiB; history and issues grouped by hash map |
| 50, 60, 68, 72 | Holds | Read (lead), with the script tests passing: notary credentials are unset before `cargo` runs; replies of the paired Mac are validated before use |
| 51 | Holds | Read: PNG chunks stripped and pixels capped from the header before decoding |
| 53, 63 | Holds (accepted residual) | Read: the chosen folder's identity is re-checked at create and at publish |
| 54, 76 | Holds with residual | Read: the app's own panels are closed at lock with the name field cleared; the backup viewer's data is readable only while its session is live. Residual in the suggested name: **L-61**. The file pickers opened through gpui (`state/attachments.rs:349`, `ui.rs:598`) are not closed by a lock |
| 55, 56, 14 | Holds | Read: quit clears the clipboard first; the tick clears before polling sync; every secret copy goes through one function |
| 59 | Holds | Read and unit tests: `attach get` writes to a hidden temp and publishes only after the whole stream authenticated. Run (lead): an existing target and a symlink target are refused and left untouched |
| 61 | Holds | Read: the "Unsaved copy" must hold every item and slot and merge as a no-op to count as covering |
| 69 | Holds | Read: attachment references are stripped when the backup's key differs |
| 71 | Holds | Run (lead): a deleted item's full id and its prefix report "is deleted", also when another item is titled with that id |
| 77 | Holds with residual | Read: a backup under a later key is refused before anything is written. The item-copy path has no such check: **L-62** |
| 80 | Holds | Read (lead): the private pasteboard is behind `test-support`, which only dev-dependencies enable; resolver 3 keeps it out of normal builds |
| L-47, L-53, L-54 | Holds | Read: the unlock-screen restore lists only validated backups from this Mac's folder and checks the password before the confirm; names on the unlock card and in toasts are sanitised and cut |
| L-55 | Holds with residual | Read: the screen locks in the trigger's turn. If the lock's work panics, the card may stay on "locking" until relaunch (Plausible, I-41) |
| `c259919` | Holds | Read: a FIFO, symlink, oversized or deeply nested `settings.json` resets to defaults, with Touch ID not offered, which is the safe direction |

## 4. New findings summary

| ID | Severity | Status | Crate | Title |
|---|---|---|---|---|
| M-09 | Medium | Reproduced † | vault-app | The password audit's planning pass is quadratic in password fields per item, on the main thread, at every vault change |
| M-10 | Medium (provisional) | Per-call cost Reproduced †; effect in the app Traced | vault-core, vault-app | Comparing a tag that contains "Σ" lowercases and allocates the whole tag |
| L-57 | Low | Library half Reproduced (lead); app half Traced | vault-app | The Touch ID policy seal is written over a header that a merge adopted in the same operation |
| L-58 | Low | Reproduced † | vault-core | A conflict loser is recorded and cut by the history cap in the same merge |
| L-59 | Low | Reproduced † | vault-sync | A directory at our blob path makes conflict absorption discard the package's only good copy |
| L-60 | Low | Traced | vault-sync | The pre-restore snapshot can miss a file that lands during a restore |
| L-61 | Low | Name: Reproduced; quarantine: Traced | vault-app | "Save decrypted copy" sets no quarantine attribute, and blank-rendering characters survive in the suggested name |
| L-62 | Low | Traced | vault-app | "Copy to current vault" has no key-direction check |
| L-63 | Low | Reproduced † | vault-core | An item that already carries a `u64::MAX` history stamp cannot be repaired |
| I-38 | Informational (Medium if confirmed) | Plausible | vault-sync | The package-folder identity check has not been run against a real provider, and iCloud may trip it on every remote change |
| I-39 | Informational | Tool output | dependencies | `serde`, `serde_core`, `serde_derive` 1.0.229 and `pin-project-lite` 0.2.17 are yanked releases |
| I-40 | Informational | Read | fuzz | No fuzz target reaches the password-unlock slot drop, merge, restore or `serialized_len_with` |
| I-41 | Informational | Read | several | Residuals of fixes that hold |
| I-42 | Informational | Read | specs, comments | Spec and comment text that contradicts the code |

Still open from before and re-confirmed: `crates/vault-macos/src/device.rs:57` reads the `device_id` file uncapped and following links at every launch (proposed in `PROGRESS.md` on 2026-12-07, not built). A FIFO planted there hangs the launch; it needs write access to the user's Application Support folder.

## 5. Medium findings

### M-09. The password audit's planning pass is quadratic in password fields per item, on the main thread, at every vault change

- **Where:** `crates/vault-app/src/audit.rs:315-322`. For each password field of an item, `plan` searches a list of the values already seen in that item (`seen_here.contains(&key)`). It is called from `audit_issues` (`state/audit_run.rs:66`) inside `vault_changed` (`state/session.rs:583`), which runs after every edit, merge, unlock, import and copy from a backup, and once when a backup viewer opens (`screens/backup.rs:407`).
- **What it defeats:** the fix of finding 11. The scoring moved to a background thread, and this new pass stayed on the main thread. The code at `fcd741d` grouped values with a hash map and was linear. It is the same class as findings 39 and 45.
- **What happens:** an item with k distinct non-empty password values costs about k²/2 comparisons of 32 bytes. A 1PUX "concealed" field imports as a password field, and the importer allows 10,000 fields per item.
- **Measured** (release build of the copied function against the real `vault-core`, same result from the track and from the lead reviewer):

  | Vault | Time of one `plan` |
  |---|---|
  | 26 items × 10,000 concealed fields, from a 7.66 MiB `export.data` that `import_1pux` accepts (21.3 MiB vault) | 0.99 s and 1.09 s |
  | The same 260,000 fields as 2,600 items of 100 | 0.05 s |
  | 90 items × 10,000 fields (64.3 MiB, the save limit) | 3.8 s |

  Twenty-six items is the most one import takes before its budget refuses; repeated imports reach the last row.
- **Who can do it:** the sender of a 1PUX file that the user imports. The import is accepted and shows nothing unusual.
- **Effect:** every later change to the vault holds the main thread for that long. The auto-lock tick, the clipboard clear and sync polling run on the same thread and wait. Nothing is exposed, and deleting the imported items ends it.
- **Fix:** count each value once per item with a `HashSet`, or keep the index of the last item beside the count in `plan.users`. Add a test that the plan's time grows linearly with fields per item, like the regression test of finding 39.

### M-10. Comparing a tag that contains "Σ" lowercases and allocates the whole tag

- **Where:** `crates/vault-core/src/item.rs:637-639`. When either string contains a capital sigma, `tag_matches` returns `a.to_lowercase() == b.to_lowercase()`. Callers on the render path: `tag_icon` (`crates/vault-app/src/templates.rs:140-145`, up to six comparisons per tag) and the filter comparison, both in the row built for every tag at each render of the sidebar (`screens/main/sidebar.rs:124-134`); `Item::is_card` pays the same per tag.
- **What it defeats:** the fix of finding 45 and the function's own comment at `item.rs:640-642`, which says a multi-MiB tag "costs a few characters". The sigma branch was added in waves A and B as a fix for a regression of the same wave.
- **Measured** (release build, per call against `"card"`, same figures from the track and from the lead reviewer):

  | Tag | Time per call |
  |---|---|
  | 4 MiB of ASCII | 0.16 ms |
  | 4 MiB of ASCII and one final "Σ" | 0.34 ms |
  | 4 MiB of "Σ" | 75 ms |

- **Effect, read from code and not run:** one tag of 8 MiB of "Σ" costs about 150 ms per comparison, so about 0.9 s per render of the sidebar while the Tags section is open. The importer has no length limit per tag (`import.rs:367-374` caps the count at 1,000 and charges the bytes to the import's budget), so by the core track's reading of the budget one import can carry about 16 MiB of tag text.
- **Who can do it:** the sender of a 1PUX file that the user imports.
- **Why provisional:** how often gpui redraws the sidebar was not measured. If a run shows the row is not rebuilt per redraw, this is Low.
- **Fix:** return false before lowercasing when the trimmed byte lengths cannot match (lowercasing changes the length by a small bounded factor), or handle the final sigma lazily. A length limit per tag at import would also bound the plain `contains` scan, which is linear already.

## 6. Low findings

### L-57. The Touch ID policy seal is written over a header that a merge adopted in the same operation

- **Where:** `Seal::of` (`crates/vault-app/src/state/touch_seal.rs:198-219`) seals the password slot ids and the salt hash of whatever header is in memory. Four paths call it after a merge may already have adopted another Mac's header:
  1. a password unlock: `state.rs:1745` → `password_unlocked` → `password_proven`;
  2. an autosave that completes a deferred password change: `seal_pending` (`touch_seal.rs:334`) checks only that the vault is not dirty;
  3. Change Password, Re-calibrate and "Use this vault on this Mac": `state/security.rs:428` and `:454`;
  4. enabling Touch ID: `state/touch_id.rs:865`, after `enroll`'s save.

  Two other paths already guard against it: the lock's save (`state/locking.rs:92-95`, "that header is not the one this Mac's proof was for") and the Touch ID unlock (`state/touch_id.rs:735-750`).
- **Guarantee broken:** 04 §2, "one who can only write the file can no longer keep Touch ID alive past the policy or hide a password change", and "a deleted mark is caught by the slot comparison".
- **What happens, for path 1:** Mac B changes the master password. This Mac receives B's file as a conflicted copy beside its own primary and is unlocked with the old password. The unlock merges the copy, so the header in memory is B's. The app then seals that header. About a second later the queued `PasswordChangedElsewhere` event locks the vault and writes the `password_changed` mark. The stored seal now matches the new header, so the check after a Touch ID unlock (`judge`, `touch_seal.rs:253-275`) passes, and the mark, which is outside the MAC, is the only thing that still asks for the new password.
- **Reproduced, library half (lead, twice):** after `unlock` with the old password returns, the session holds the other Mac's password slots and salt, `PasswordChangedElsewhere` is queued and not yet handled, and the primary on disk opens only with the new password (appendix A.2). The app half, the seal over that header, is from reading `state.rs:1745` and `touch_id.rs:534-553`; the existing tests seal before the change or cover only the Touch ID and lock paths.
- **Who can do it:** a person with the user's login session who can edit `settings.json`. They delete `password_changed.<vault id>`; the owner's next Touch ID unlock then opens the vault with no notice, although the new password was never typed on this Mac. It needs one of the four paths to coincide with a password change on another Mac. Path 1 happens on its own with provider conflicted copies.
- **Fix:** seal only the header the proof was made against. Capture the password slot ids and salt before the operation's merge, or subscribe first as `locking.rs` does, and withhold the seal when the operation's own events include `PasswordChangedElsewhere`. One test per path that deletes the mark and expects a refusal.

### L-58. A conflict loser is recorded and cut by the history cap in the same merge

- **Where:** `crates/vault-core/src/vault/merge.rs:750-761` pushes the losing value at the first free stamp from its own `modified_at`; `normalize_history` then keeps the 10 newest entries (`merge.rs:1337`).
- **Guarantee broken:** 03 §5, "UI shows the losing value in field history for `password` and `pin` fields …, so nothing is lost", and the comment at `merge.rs:1117-1118`, "Without such a marker a loser is lost only when no stamp is free at or after `d`". The loser is ranked by when it was written, not by when it was superseded.
- **Reproduced † (appendix A.3), no clock skew, no deletion marker:**

  | Schedule | Result on both devices after syncing |
  |---|---|
  | B sets the password. A, not yet synced, changes the PIN ten times and then the password | B's password is in neither the field nor the history. The same edits made in order on one device keep it |
  | B sets a new password. A, not yet synced, changes the PIN ten times and then renames the password field | The field shows the old password, and B's new password is kept nowhere |

  A third schedule in the probe, the same field changed eleven times on A, also drops B's value, but so would those edits on one device; that one is the cap working as stated.
- **Who it affects:** no attacker is needed. It takes ten or more password or PIN changes on one item on one device between the other device's change and the sync. The value survives only in the losing device's local backups. The property test's law exempts the case (`crates/vault-core/tests/merge_props.rs:1649`, "the item's history reached the cap of 10 on some device"), but the limits stated in 03 §5 for a lost loser all require a deletion marker, and this needs none.
- **Fix:** keep the losers recorded in this merge out of the truncation and drop older entries instead. Otherwise state the limit in 03 §5 and correct the comment.

### L-59. A directory at our blob path makes conflict absorption discard the package's only good copy

- **Where:** `crates/vault-sync/src/synced/reconcile.rs:937` (`Ok(m) if m.is_dir() => continue` in the gate that decides whether we already hold a blob) and `crates/vault-sync/src/synced/attachments.rs:460` (the copy step skips a directory at the destination). The package is then deleted at `reconcile.rs:726`.
- **What it defeats:** the fix of finding 3, whose stated case list includes a primary counterpart that is "a non-file". 03 §6 step 4 says a directory is "neither checked nor moved"; it does not say the package is then discarded.
- **Reproduced † (appendix A.4):** with our `attachments/<id>.bin` replaced by a directory and a genuine conflicted package holding the authentic blob, the package is merged and deleted and no good copy is left under the folder. Control, a bit-flipped file in place of ours: ours is moved aside and the package's copy is published.
- **Who can do it:** someone who can write the sync folder, and they could delete the package themselves, so this gives an attacker nothing new. It matters as a gap in a recovery path: another device may still hold the blob, but attachments are not backed up.
- **Fix:** in the gate, treat anything other than a regular file at our path like a blob that fails to authenticate, and keep the package while its copy authenticates.

### L-60. The pre-restore snapshot can miss a file that lands during a restore

- **Where:** `crates/vault-sync/src/synced/restore.rs:141` reads the primary under the package lock, `:205` takes the pre-restore snapshot of those bytes (and runs a retention pass, which can take seconds on a large backup set), and `:260` reads the primary again and merges it before the restore is stamped over it.
- **What it leaves open:** finding 42's fix binds only the verbatim path to the file it examined. On the restamp path, a provider can deliver another Mac's `vault.bin` between the two reads; providers do not honour the package lock. That version is merged into memory and then overwritten by the restore's stamps, and the snapshot holds the earlier file. 03 §4 says the restore "first snapshots the current file".
- **Effect:** the other Mac's non-history edits from that moment exist only in its own snapshots. It needs a restore while another Mac is saving. Traced, not run.
- **Fix:** after the second read, snapshot again if the primary's identity changed, or run the retention pass only after the restore's save.

### L-61. "Save decrypted copy" sets no quarantine attribute, and blank-rendering characters survive in the suggested name

- **Where:** `write_plain` (`crates/vault-app/src/state/attachments.rs:1297-1322`) creates, writes and renames; nothing in `vault-app`, `vault-macos` or `vault-cli` sets `com.apple.quarantine`, and `scripts/Info.plist` has no `LSFileQuarantineEnabled`. `suggested_file_name` (`crates/vault-app/src/text.rs:202`) strips control, bidi and format characters but not letters that render blank, such as U+3164, U+115F, U+2800 and U+034F.
- **Reproduced (name):** the sanitiser returns `invoice.pdf` + eight U+3164 + `.terminal` unchanged, so the real extension can sit out of view in the save panel. **Traced (quarantine):** no saved file was opened.
- **Effect:** an attachment that arrived by sync is written as an ordinary local file, so macOS shows none of the warnings it shows for downloaded files. A `.terminal` file runs its command when opened and does not need the execute bit.
- **Who can do it:** only a device that holds the vault key can add an attachment (the 1PUX importer skips attachments), and the user must save the copy and open it. That position is outside the threat model, hence Low.
- **Fix:** set `com.apple.quarantine` on the temp file before the rename, or enable `LSFileQuarantineEnabled`; strip default-ignorable and blank-rendering code points from the suggested name.

### L-62. "Copy to current vault" has no key-direction check

- **Where:** `copy_backup_item` and `copy_item` (`crates/vault-app/src/state/viewer.rs:96-143`). The check of finding 77 exists only in `crates/vault-sync/src/synced/restore.rs:472` (`check_key_direction`).
- **What it leaves open:** a backup taken under a later vault key cannot be restored into a file on an earlier key, but each of its items can be copied in. If `vault.bin` was replaced by a copy from before a key replacement and the user copies an item from a newer backup, the next save seals that item under the retired key.
- **Who can do it:** someone who holds the retired key and can write the sync folder, plus the user doing the copy. The app already warns in this state ("This vault file is from before the newest vault key this Mac has seen for it", `state/local.rs:40`), and anything the user types into such a session is sealed under the old key as well. Traced, not run.
- **Fix:** apply the same epoch comparison in `copy_backup_item` when the keys differ.

### L-63. An item that already carries a `u64::MAX` history stamp cannot be repaired

- **Where:** `crates/vault-core/src/vault/restore.rs:271` with `newest_stamp` (`:348-366`), which counts `removed_history`; `remove_history_entry` (`crates/vault-core/src/vault.rs:1215-1216`) records the deleted entry's stamp as a marker.
- **Reproduced †:** restoring a backup that holds such an item is refused with `StampExhausted`. After the entry is deleted the marker carries the same stamp, so a fresh backup is refused too. Only a backup taken after the item was deleted permanently restores, and every earlier backup stays refused.
- **Who it affects:** only a vault that imported a hostile 1PUX file with a build from before 2026-12-06. New imports are clamped (`import.rs:995-1005`).
- **Fix:** leave history and removed-history stamps out of the exhaustion test, or clamp such stamps at unlock.

## 7. Informational findings

### I-38. The package-folder identity check has not been run against a real provider (Medium if confirmed)

`SyncedVault` records the package folder's device and inode at open (`crates/vault-sync/src/package.rs:178`) and refuses every write when they differ (`synced.rs:1157`), with `SaveBlocked::ForeignVault`; `poll` then does not read the folder either (`synced/reconcile.rs:190-192`). The rule was added on 2026-12-07 for finding 23 and tested on local APFS. 03 §2 states one limit, a network share's remount.

`scripts/Info.plist` declares the vault type as a package, and 03 §6 already expects iCloud to treat it as one document (whole-package conflicted copies). If iCloud Drive applies a remote change by replacing the package folder, its inode changes each time, and the receiving Mac would show the "moved folder" strip, stop saving and stop reading the new version until the vault is reopened. Edits would survive only as an Unsaved copy at lock. This review could not confirm or rule that out.

The check takes two Macs and a few minutes: put a test vault in iCloud Drive, note `stat -f '%d %i' <name>.vault` on Mac A, save a change on Mac B, wait for it to arrive on A, and compare. The same check on Dropbox is worth doing, since the two-Mac script has not been run to completion since the rule was added. If the inode changes, one option is to accept a real directory at the same path whose `vault.bin` carries our vault id and to refuse only a symlink, a missing path or another vault.

### I-39. Yanked releases in the lockfiles

`cargo audit` reports four yanked crate versions in the root lockfile: `serde`, `serde_core` and `serde_derive` 1.0.229 and `pin-project-lite` 0.2.17. The three `serde` entries are new since the 2026-12-04 review, and they are also in the `qa/spec-checks` and `fuzz` lockfiles. `cargo deny` passes because `deny.toml` sets `yanked = "warn"`. No advisory names them, and the reason for the yank was not looked up. Suggested: `cargo update -p serde -p serde_core -p serde_derive -p pin-project-lite` in all three places, then the usual checks.

### I-40. Fuzz coverage of the new code

No fuzz target reaches the password-unlock step that drops unverifiable slots (`vault.rs:595-602`): `vault_parse` uses a zero key and the key path, and `vault_unlock_key` covers formats 3 and 4 only. No target reaches merge, restore or `serialized_len_with`. `import_1pux_json` executes the new clamp and masking code but asserts neither. Unit and property tests exist for each of these; the gap is in fuzzing only.

### I-41. Residuals of fixes that hold

| Area | Residual |
|---|---|
| CSV export (31) | The export is one `write_all` (`state/transfer.rs:131`), so after a lock up to 64 MiB of plaintext still reaches the temp file before it is emptied and removed. A quit whose wait gives up leaves the temp for the sweep, up to 10 minutes |
| Import size (13) | "Copy to current vault" from a backup inserts without the size check; the save then fails with the persistent too-large message |
| Notes (17) | A parse running at lock keeps its plain copy of the note until it returns; the copy is then freed without wiping |
| Selection copy (10) | The plain-text and pending note views are one more place where selecting and copying bypasses the concealed clipboard path, of the kind already accepted |
| CSV formulas (1) | Password and one-time-code cells are written as they are. A value starting with `=`, `+`, `-` or `@` stays a formula for a spreadsheet app that evaluates CSV; the export warning says so |
| Wide items (39) | `update` on a 10,000-field item takes about 110 ms per call and `restore_content_from` about 54 ms; attachment and marker lookups in `merge_live` are still linear scans, reachable only from a key holder's file |
| History reveal (43) | Correct today; the render-side revision relies on every in-memory merge site calling `bump_history_gen` |
| Lock (L-55) | If the lock's work panics, the task is re-stored (`state/locking.rs:182-186`) and the card may stay on "locking" until relaunch. Plausible, it depends on gpui's handling of a panicking task |
| Clipboard record (55) | The record matches the boot time to the second; a logout and login keeps the boot time and restarts the change count |
| Attachment names | Attachment names are drawn without the label sanitiser in the attachment rows and the save confirmation (`screens/main/attachments.rs:141`, `:420`). Not checked whether an earlier review accepted this |

### I-42. Spec and comment text that contradicts the code

- 03 §1.2 says "the code does not ignore ENOSYS, which errs on the safe side". `dir_sync_ignorable` (`crates/vault-sync/src/atomic.rs:207`) ignores `ErrorKind::Unsupported`, which the standard library maps from ENOSYS, and its own comment says so.
- 04 §2 says the seal is made at every password proof; paths 2 to 4 of L-57 seal a header that no proof on this Mac covered.
- 03 §5 lists no limit for L-58, and `merge.rs:1117-1118` states the opposite.
- `crates/vault-core/src/error.rs:1-6` still says `RestoreRefused` and `ResealRefused` await a spec amendment; 01 §7 lists both.
- `crates/vault-core/src/import.rs:602-605` describes a parsed `serde_json::Value` tree; 02 says the typed streaming reader replaced it.
- `crates/vault-sync/src/atomic.rs:59-64`: the doc comment of `with_hash` now sits above the new `hash()`.
- 02 says `serialized_len_with` gives "the same number for any `now` ≥ 2^32"; that holds only if no stamp inside the items is below 2^32.

### M-03 after the seal (follow-up of I-28)

Wave E put a MAC over the Touch ID policy entry (`local_state_mac`, keyed from the vault key, per vault id and key epoch). The answer to "what can a person who edits `settings.json` still change":

| Part of the entry | Authenticated | Effect of editing it |
|---|---|---|
| Time of the last password unlock, password slot ids, salt hash, key epoch, the enclave slot id this Mac proved | Yes | The check after a Touch ID unlock fails and the password is required |
| Rolling the whole entry back to an older valid one | Yes, as that older state | Only stricter: an older clock, and a salt mismatch after a password change |
| Another vault's entry copied in | Fails the MAC | Refused |
| Deleting the entry | | Touch ID is not offered |
| The running failed-attempt counter | No | Resets the attempts (a stated limit) |
| The `password_changed` mark | No | Backed by the header comparison, except in the four paths of L-57 |

M-03 is narrowed to L-57 and the attempt counter. It is closed for the policy clock, which was its main point.

## 8. Controls verified as correct

### Cryptography and format

- Every line added to `crypto.rs` matches 01 §3: the HKDF label, a full-length HMAC-SHA256 with the crate's constant-time `verify_slice`, keys in `Zeroizing`, no change to any AAD or nonce.
- The merge "oracle" (`vault/merge/oracle.rs`) is test-only (`#[cfg(test)]`); the production merge differs from it by two shortcuts that both imply equal bytes.
- 83,000 random merge schedules on two and three devices converged and lost no value that was never deleted, apart from the condition of L-58.
- Planted slots in a never-stamped pre-format-3 file are dropped at a password unlock and cannot be adopted by a merge.

### Storage and sync

- No write into the package skips the folder identity check (save, restore, key replacement, attachments, Repair, discard, the Unsaved copy, temp files).
- The backlog caps delay a genuine conflicted copy and never hide it.
- Backup retention deletes a snapshot only when every keeper already contains it.
- A FIFO, device, symlink or directory offered as a user file is refused at once, by the library and through the CLI.

### Application

- No typed master password survives a lock trigger in a field that a later key press submits.
- Every copy of a secret goes through the concealed clipboard path; the clipboard is cleared before the quit wait and at launch after a crash.
- A refused `settings.json` falls back to defaults that do not offer Touch ID.
- The password-audit cache holds keyed BLAKE3 hashes under a random per-session key, in memory only, and is replaced at lock.

### macOS integration, CLI, scripts and dependencies

- `strip_acl` fails closed and its FFI declarations match `<sys/acl.h>`. Through the CLI, an export and a decrypted attachment written into a folder with an inheritable allow entry came out mode 0600 with no ACL.
- The save panel's forced cancel takes the pending callback before tearing the panel down, so a late completion cannot deliver a path.
- The test-only pasteboard hooks are not compiled into normal builds.
- CLI output neutralises terminal escapes and bidi characters in titles and values; a card number prints as its last four digits; a field created with `--set-env` is masked.
- `package.sh` unsets the notary variables before `cargo` runs; entitlements are still an empty dictionary checked for equality.
- No dependency was added to the graph since `fcd741d`.

## 9. Remediation plan

### First

1. M-09: a set per item in `audit::plan`, with a linear-growth test (vault-app).
2. M-10: a length check before lowercasing in `tag_matches`, and a length limit per tag at import (vault-core). Measure a sidebar frame with an 8 MiB "Σ" tag to settle the rating.
3. L-58: exempt this merge's recorded losers from the history truncation, or state the limit (vault-core; no format change either way).
4. L-57: seal only the proven header in the four paths, one test per path (vault-app).
5. I-38: the two-Mac `stat` check on iCloud Drive and Dropbox. No code until the result is known.

### Next

- L-59 and L-60 (vault-sync): non-file at our blob path keeps the package; snapshot again when the primary changed during a restore.
- L-61 and L-62 (vault-app): quarantine attribute and blank-character stripping; the epoch comparison in the copy path.
- L-63 (vault-core): take history stamps out of the exhaustion test.
- `device.rs:57`: the capped, no-follow read already proposed.

### Housekeeping

- I-39: update the yanked crates in the three lockfiles and run `cargo deny check`.
- I-40: a fuzz target that unlocks format 1 and 2 files by password, and one for merge.
- I-42: the spec and comment corrections.

## 10. Limits of this review

- This is a scan of the changes since `fcd741d`, not a whole-tree review. Unchanged files were read only where a fix touches them.
- The two `vault-app` tracks read code and did not build or run the app. M-09 is measured on a copy of the function, which differs from `c259919` only in line breaks, linked against the real `vault-core`. M-10's per-call figure is the real `vault-core` function; its effect per frame is arithmetic.
- Timings are from one Mac (10 cores), release builds without the `dist` profile's link-time optimisation.
- "No test reaches" in I-40 is by search; no coverage tool is installed.
- The secret search is by pattern and looks only for common key and token shapes.
- The `vault-macos` tests ran with `VAULT_SKIP_GUI_TESTS=1`, so the three tests that show windows skipped that part.
- The tracks are instances of the same family of models as the builders. They were told to distrust the progress log, and the lead reviewer re-checked their main findings, but shared blind spots are possible.

## Appendix A. Reproductions

Each probe is a scratch crate outside the repository with path dependencies on `crates/vault-core` (feature `sync`) and `crates/vault-sync` (feature `test-support`), as in `qa/spec-checks/Cargo.toml`, and the test KDF parameters.

### A.1 M-09

Build `export.data` with 26 items, each with 10,000 section fields of the form `{"value":{"concealed":"<n>"}}` (n distinct), zip it as a `.1pux`, and pass it to `vault_core::import::import_1pux`; it is accepted. Insert the items into a new vault and time `audit::plan(&vault, &Scores::default(), &HashSet::new())` with `plan`, `passwords`, `ValueKey` and `Scores` copied from `crates/vault-app/src/audit.rs`. Control: the same number of fields as 2,600 items of 100.

### A.2 L-57, library half

```rust
// Mac A creates the vault with the OLD password and saves; `ours` = its vault.bin.
// Mac B opens the same package, unlocks with OLD, and changes the password:
b.edit(|u| u.change_password(&old(), &new(), fresh_salt_kdf, NOW + 10)).unwrap().unwrap();
b.save().unwrap();
// The provider leaves B's file as a conflicted copy beside A's unchanged primary.
fs::rename(path.join("vault.bin"), path.join("vault 2.bin")).unwrap();
fs::write(path.join("vault.bin"), &ours).unwrap();
// Mac A relaunches and unlocks with the OLD password.
let mut a = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
a.start_watching().unwrap();
while a.pending_candidates_for_tests() > 0 { a.poll(); }
let events = a.subscribe();
a.unlock(&old()).unwrap();
```

Output, both runs: the unlock succeeds; the header in memory right after it, before any poll, has the other Mac's password slots and salt; `PasswordChangedElsewhere` is queued; the primary on disk now opens with the new password and not with the old one.

### A.3 L-58

```rust
let t0 = 1_800_000_000_000u64;
let mut a = UnlockedVault::create(&pw, KdfParams::for_tests(), DEV_A);
let mut item = Item::new("bank", DEV_A, t0);
item.fields.push(Field::new("password", FieldKind::Password, s("P0"), t0));
item.fields.push(Field::new("pin", FieldKind::Pin, s("0000"), t0));
let id = a.insert(item, t0);
let (fpw, fpin) = (a.get(id).unwrap().fields[0].id, a.get(id).unwrap().fields[1].id);
let mut b = clone_as(&a, DEV_B);                       // serialize, parse, unlock_with_key
b.set_field(id, fpw, s("B-NEW"), t0 + 1_000).unwrap();
for i in 0..10u64 { a.set_field(id, fpin, s(&format!("{:04}", i + 1)), t0 + 2_000 + i).unwrap(); }
a.update(id, t0 + 3_000, |it| it.fields[0].name = "Password (bank)".into()).unwrap();
let (a0, b0) = (clone_as(&a, DEV_A), clone_as(&b, DEV_B));
a.merge_from(&b0).unwrap();
b.merge_from(&a0).unwrap();
```

Output, both runs: on both devices the field `Password (bank)` holds `P0`, and `B-NEW` is in neither a field nor the history.

### A.4 L-59

```rust
// A vault with one attachment, saved. `good` = the bytes of attachments/<id>.bin.
// A genuine conflicted package beside it: a copy of vault.bin and the good blob.
// Then our blob is replaced by a directory:
fs::remove_file(&ours).unwrap();
fs::create_dir(&ours).unwrap();
let mut v = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks)).unwrap();
v.unlock(&pw()).unwrap();
v.start_watching().unwrap();
while conflict.exists() { v.poll(); thread::sleep(Duration::from_millis(25)); }
```

Output, both runs: the conflicted package and its blob are gone, ours is still a directory, and no file under the folder equals `good`. Control with one flipped bit in our blob in place of the directory: ours is a good file again and one good copy exists.
