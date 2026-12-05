# The Vault: security review (scan of the changes since 2026-11-28)

| | |
|---|---|
| **Date** | 2026-12-04 |
| **Commit reviewed** | `e637539` (branch `main`, clean tree before and after). Line numbers are this commit's unless marked |
| **Later commit** | `fcd741d` ("first fixes", same day) landed after the scan and before this report was written. `PROGRESS.md` there notes that the pasted summary it worked from had lost the fix-first list; this report restores it. Every finding below also carries its state at `fcd741d`, from re-running the reproduction against that commit (`vault-sync`, `vault-core`) or from reading the diff (`vault-app`). The fix commit was not otherwise reviewed |
| **Previous review** | `docs/qa/security-review-2026-11-28.md` at `30d3b07`; 17 commits since, about 18,300 lines added and 3,700 removed in `crates/` outside test files |
| **Scope** | The changes since `30d3b07`: all five crates, the release scripts, the two-Mac test script, the dependency manifests and policy, and the fuzz targets' coverage of format 4. Files unchanged since the previous review were not re-read |
| **Method** | Two jobs per track, as before: try to break each fix of the previous review, then look for new defects in the new code. Three parallel source-review tracks with reproductions built outside the repository; the lead reviewer's own pass over the `vault-macos`, `vault-cli`, script and dependency changes; the lead reviewer re-ran the reproductions behind the main findings; baseline of tests, lints, the spec-check ledger, `cargo deny`, `cargo audit`, property tests at 2,000 cases and all eight fuzz targets |
| **Prepared by** | Claude Code (AI review). This is not an independent professional audit and does not replace one. |
| **Finding ids** | Continue the earlier numbering (L-47…, I-27…), so an id names one finding across the reports. There is no new Medium; M-09 is unused |

## 1. Verdict

**Still no way was found for someone without the vault key to read secrets or forge vault content.** No Critical, High or Medium finding. Format version 4, the key ratchet, the parse bounds and the bounded importers held against every relabel, splice, header edit and hostile input tried, and the concurrent-merge splice of M-06 is refused at format 4.

One regression should be fixed first: one changed byte in `vault.bin` now leaves the vault with no way out from inside the app (L-47). The other findings are, as in both earlier reviews, around the cryptography and not in it: the new local backups, the delete-after-merge rule for conflicted copies, the lock path and text on the unlock screen.

| Severity | New | Nature |
|---|---|---|
| Critical | 0 | |
| High | 0 | |
| Medium | 0 | |
| Low | 10 | One regression that blocks recovery in the app; a conflicted copy deleted too early; backup retention and the backups folder; planted slots in very old files; text on the unlock screen; a lock that can stall; Touch ID after a password change elsewhere |
| Informational | 11 | Design limits, documented residuals, assurance gaps, wording |

Fixes of the previous review, by outcome (section 3 has the table):

| Outcome | Findings |
|---|---|
| Holds | M-06 (at format 4), M-08, L-26, L-28, L-29, L-32, L-33, L-34, L-38, I-17, I-18, I-19 |
| Holds by code, read and not run | L-37, L-41, L-43, L-45, L-46, I-21, I-22 |
| Holds, with a residual listed in this report | L-30 (L-49), L-31, L-36 (L-53, L-54), L-39 (L-50, I-30, I-31), L-42, I-15, I-20, I-23 (I-36) |
| Gone with the KeePass import | M-07, L-44 |
| Incomplete | L-27 (L-52), L-35, L-40 (L-55) |
| Open as before | M-03 (I-28), I-16, and M-06 on files below format 4 (I-27), which the spec states |
| Not re-assessed | I-01, I-24, I-25 and the items of I-26 not named in section 3 |

### The five things to fix first

1. **L-47: one changed byte in `vault.bin` locks the vault out in the app (regression).** Relabelling the format version byte from 4 to 3, or flipping one bit in the password slot while the app is closed, makes the app reject the correct password. Restore from the intact local backups is refused in every state, and Repair finds nothing. No data is lost, but recovery means replacing the file by hand. The same edit against `30d3b07` could still be restored. Anyone with write access to the sync folder can do this. Reproduced, and still reproduces at `fcd741d`.
2. **L-48: a provider's conflicted copy can be deleted while `vault.bin` is behind.** When the merge changes nothing in memory, the save is a no-op and the copy is deleted without checking the primary. A quit, lock or crash before the next poll then loses the newest edits. No attacker is needed. Reproduced with forced timing; the window is about one second. Still reproduces at `fcd741d`.
3. **L-55: locking can stall for up to about 40 seconds.** `lock` saves a dirty vault first, on the main thread, and that save can wait for an iCloud download and the package lock. Traced from code, not run. Unchanged at `fcd741d`.
4. **L-53 and L-54: attacker-chosen text still reaches the unlock screen.** A planted file name fills a toast with about 190 readable characters, and the vault name on the unlock card is the raw package file name, bidi characters included. Both are display only. Unchanged at `fcd741d`.
5. **M-03 remains open (I-28).** The Touch ID re-authentication policy is still an editable settings file. The new vault-key tag says whose entry it is and does not authenticate its contents; writing the current time into `settings.json` passes as before.

### What has not been verified

- **The GUI was not driven.** Toast text, the unlock card and the lock stall are from code and from probes that call the app's own sanitisers on copied source. `vault-app` tests were run; the app was not.
- **Touch ID, the Keychain and the Secure Enclave on hardware**, and any signed or notarised build.
- **A real iCloud or Dropbox folder and two real devices.** Every sync finding was shown with the libraries on local APFS. L-48 in particular depends on how a provider orders its writes.
- **Files unchanged since `30d3b07`** were not re-read, and parts of the app's screens were only skimmed (section 10).
- **The fix commit `fcd741d`** beyond the states given per finding.

## 2. Scope and method

### What changed since the previous review

Seventeen commits landed between `30d3b07` and `e637539`: two fix waves for the 2026-11-28 review, format version 4 (the manifest binds each record's bytes, key replacement is a ratchet with `key_epoch`, per-Mac settings are tagged with a value derived from the vault key), one-step "change password and replace the key" with attachments re-sealed, Repair for a broken `.lock` or `vault.bin`, backups moved out of the synced package into a per-Mac local folder, provider conflicted copies deleted after a merge, restore as "a change made now", the `PasswordChangedElsewhere` event, removal of the KeePass importer and its vendored crate, a typed and bounded 1PUX reader, CLI export temp handling, window raising in `vault-macos`, the release-script fixes, and a two-Mac test script. This review treats that code as the least examined part of the project.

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
| Core: `vault-core` | `crypto.rs`, `kdf.rs`, `error.rs`, `vault.rs`, `vault/restore.rs`, `format.rs` (non-test part), `import.rs`, `import/model.rs`, the `merge_from` half of `vault/merge.rs`, specs 01 and 02 and their diffs | Ten probe binaries in a scratch crate |
| Sync: `vault-sync` | The changes since `30d3b07` (local backups, delete-after-merge, restore, Repair, rotation), spec 03 | Nine throwaway integration tests using the crate's `test-support` hooks, plus one probe against `vault-sync` extracted from `30d3b07` |
| App: `vault-app` | The state layer in depth; the screens through two delegated read passes, with every claim used in this report re-read by the track | Two probes against the real `vault-core` and `vault-sync`; the app itself was not built by the track |
| Lead reviewer | `vault-macos` (`window.rs`, `status_item.rs`, `activation.rs`, `lib.rs`), `vault-cli`, `scripts/package.sh`, `scripts/check-entitlements.sh`, `scripts/two-mac/run.sh`, `Cargo.toml`, `Cargo.lock`, `deny.toml`, `.gitignore`, the three core fuzz targets | The baseline; re-runs of the tracks' reproductions |

Each finding is marked **Reproduced** (run; the sync and app tracks ran every reproduction twice with the same output), **Traced** (followed in code, not run) or **Plausible** (needs a runtime or hardware check). A dagger (†) means the lead reviewer re-ran the track's reproduction and got the same result, at `e637539`, at `fcd741d`, or both.

### Baseline at `e637539`

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | Clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | Exit 0 (only the third-party `block v0.1.6` future-incompatibility notice) |
| `cargo nextest run --workspace --exclude vault-app --exclude vault-macos` | 1,141 passed, 17 skipped |
| `cargo test -p vault-app` | 892 passed, 2 ignored |
| `VAULT_SKIP_GUI_TESTS=1 cargo test -p vault-macos` | 78 passed, 2 ignored |
| Spec-check ledger (`qa/spec-checks`) | 463 passed |
| Property tests, `VAULT_PROPTEST_CASES=2000` | 19 passed |
| Fuzzing, 60 s per target | All eight targets clean, 2.27 million executions in total, no crash, no artifact. The run was half the 120 s that `CLAUDE.md` gives |
| `cargo deny check` | advisories, bans, licenses, sources all ok |
| `cargo audit` | Root: no vulnerability; 9 unmaintained warnings (`chrono`, `instant`, `paste`, `rustls-pemfile`, `rustybuzz`, `ttf-parser`, `zbus_names`, `zvariant`, `zvariant_derive`) and one yanked crate (`pin-project-lite`). `qa/spec-checks` and `fuzz`: `chrono` and `pin-project-lite` only |
| Dependencies since `30d3b07` | No crate added to `Cargo.lock`; `keepass` and 17 transitive crates removed. No HTTP or TLS client in the macOS app's dependency graph |
| Secrets in tracked files and history | None found |
| `unsafe` | Only in `vault-macos`, each block with a `SAFETY` comment; no new block since `30d3b07`. `vault-core` and `vault-sync` carry `#![forbid(unsafe_code)]` |
| Repository after the scan | Unmodified |

At `fcd741d` only the reproductions were re-run; the baseline was not.

## 3. Status of the previous findings

Verdicts are from this review's attempts to bypass each fix, not from the earlier Status column.

| ID | Verdict now | Evidence and residual |
|---|---|---|
| M-03 | **Open as before** | Setting `last_password_unlock_at` to now and `failed_touch_attempts` to 0, or deleting `password_changed`, passes as before. The new tag is an owner label: **I-28** |
| M-06 | Holds at format 4 † | The 2026-11-28 script on format 4: both files at stamp 10001, B's record in A's file is `Tampered(Manifest)` by password and by key; also with B's manifest, with A's own record from a second serialize, and with the manifest of a second serialize. Open on files below 4, as spec 02 guarantee 6 states: **I-27** |
| M-07 | Gone | KeePass import was removed |
| M-08 | Holds | A 1 MiB section title with 2,000 or 800 fields: `TooLarge` in 0.01 s, peak 74 and 72 MiB including the probe's own buffers (was 2.1 GB); 60 fields import |
| L-26 | Holds | Twin keys equal after canonicalisation are `Malformed` at parse, in the header and in records, versions 1 and 2. A single non-canonical unknown key is dropped at unlock and three saves reopen |
| L-27 | **Incomplete** (core half); holds (sync half) | Ballast, unknown keys in the KDF map and opaque slots are gone after the first save (20,289 to 330 bytes). Slots of a known kind are not: **L-52**. Sync half: 30 saves in one hour wrote 0 extra snapshots; one extra per launch remains, as the spec states |
| L-28 | Holds | 64 MiB of one-byte items refused in 0.00 s; the worst accepted shapes take 0.90 to 1.09 s and about 80 to 110 MiB over the probe's baseline |
| L-29 | Holds | After `change_password_and_rotate` the old password and the old key give `WrongPassword`, the new password opens, the epoch is 1. Old slots and KDF parameters transplanted into the new file give `Tampered(Item)`. A stale device with a later stamp loses the header merge in both directions. The attachment re-seal in `vault-sync` was read, not run; see **I-35** |
| L-30 | Holds for planted copies; residual | Plants now need local write access. The comparison is beaten by a rolled-back lineage: **L-49** |
| L-31 | Holds with residual | Junk at `orphaned/<id>.bin` with the real blob at `.1`: the real one moves back and reads correctly, the junk expires. Residual: junk planted in place of the blob blocks the move-back, and the authentic copy stays in quarantine and never expires |
| L-32 | Holds | 12,000 planted names: 0 extra snapshots, `backups_truncated()` is true, one notice. The signal is a getter and a log line, not an event. The folder is local now |
| L-33 | Holds | `.lock` as a directory, symlink, dangling symlink and FIFO, and `vault.bin` as a directory, symlink and FIFO: all refused, all moved aside by both repair calls, the outside target untouched |
| L-34 | Holds | A blocked session over 5 lock and unlock rounds: one Unsaved copy, in the local folder, 0600 in 0700. A planted `…2099…-unsaved` name in the package is ignored |
| L-35 | **Incomplete** | The 10 s deadline and the reset on lock hold. The decode cannot be stopped and `qr_decoding` stays set until it returns (`crates/vault-app/src/state/qr.rs:181-187`), so after one hostile image every later scan is refused with a toast for the life of the process and a core stays busy. `rqrr =0.11.0` is still uncapped. At `fcd741d` images over 24 Mpx or 8192 px per side are refused; the commit's notes record that a time bound was not achieved (15 s and 55 s measured) and that the owner's decision is pending |
| L-36 | Holds with residuals | Control characters, bidi characters and folder paths come out clean. The free-text route keeps only a 200-character cap: **L-53**. The vault name on the card is not sanitised: **L-54** |
| L-37 | Holds by code | The flag is set at unlock, drawn as a strip while unlocked and cleared only by Keep, a restore or "Use this vault". No later toast or planted copy clears it |
| L-38 | Holds | `on_disk_freshness()` is `None` with a forged stamp of 2^64 − 256 in every state tried. In the app (read, not run) the anchor is raised from the authenticated peer, and stamps over a day ahead are ignored and healed |
| L-39 | Holds for tagged entries, by code | A same-id file followed through password unlock, a Touch ID attempt, upgrade and rotation is refused at each point. Residuals: untagged entries (stated in spec 04 §2), **I-30**, **I-31**, and the backups folder for every caller but the app: **L-50** |
| L-40 | **Incomplete** | The tick now decides the lock before polling. The lock's own save and the poll still run on the main thread: **L-55** |
| L-41 | Holds by code | The toast names Re-calibrate, and re-calibration starts from the recommended costs |
| L-42 | Holds for the named shapes | `sshKey`, `details.password`, `otpauth://` in text and URL fields, OTP and recovery-code names are all masked, in CSV too. Residual in I-37 |
| L-43 | Holds by code | stderr no longer goes through the quiet-exit helper |
| L-44 | Gone | The vendored crate left with the KeePass import |
| L-45 | Holds by code | `--target-dir target`, the old binary is deleted first, and the script fails if none is produced |
| L-46 | Holds by code | Only `codesign -d --entitlements - --xml` is used, and an independent deny-list is checked through PlistBuddy |
| I-15 | Holds within a session | In the L-47 run a locked session answers `FileChangedSinceVerified`. A fresh process still reads `WrongPassword`, having no verified copy to compare |
| I-16 | **Open as before** | A planted `created_at` of 4102444800 passes into the format 4 binding, on an unstamped version 1 file and on a stamped version 2 file †. `vault.rs:1556` documents that `created_at` stays, which contradicts spec 01 §9 |
| I-17 | Holds | A 3.6 MB file with a huge duplicated key gives an 86-character error; hostile `kdf.alg` and `record.t` give 120 characters with ESC and U+202E escaped |
| I-18 | Holds | 0 quarantine listings in 100 `attachment_state` calls |
| I-19 | Holds (moot) | The local folder asks no cloud hooks; the not-downloaded state is gone |
| I-20 | Holds by code, with residual | The guard removes the temp file on error and on panic; the sweep deletes only exact names that are regular files of this user and 10 minutes old. A kill leaves the file until the next launch or unlock |
| I-21 | Holds by code | The 500 ms guard is checked in the handlers and the armed state is cleared on Settings open and close and on lock. It still needs an eye check |
| I-22 | Holds by code | `--no-validate` on `notarytool store-credentials` |
| I-23 | Partly | `vault_parse`, `vault_unlock_key` and `inner_payload` cover format 4; the KDBX path is gone. The 1PUX reader is still hardly reached: **I-36** |
| I-26 | Mixed | The Touch ID prompt is sanitised and the lock toast wording is right. A dev build still turns Touch ID off for the signed build, and gpui's own panels are still not closed by a lock (their results are discarded). The other items were not re-checked |
| I-01, I-24, I-25 | Not re-assessed | The I-25 test passed in this review's single run of the suite |

## 4. New findings summary

| ID | Severity | Component | Finding | Evidence | At `fcd741d` |
|---|---|---|---|---|---|
| L-47 | Low | vault-sync, app | One changed byte in `vault.bin`: the correct password is rejected, restore is refused, nothing in the app recovers. Regression | Reproduced † | Open, re-run † |
| L-48 | Low | vault-sync | A provider's conflicted copy is deleted while `vault.bin` is behind and the session reads clean | Reproduced †, timing forced | Open, re-run † |
| L-49 | Low | vault-sync | After a whole-file rollback plus one edit, retention deletes the only snapshot holding the lost change | Reproduced † | Open, re-run † |
| L-50 | Low | vault-sync, CLI | The local backups folder is keyed by the plaintext vault id alone | Reproduced † at the library level | Open, re-run † |
| L-51 | Low | vault-sync | A package name over about 200 bytes makes every snapshot and Unsaved copy fail | Reproduced | Fixed: no longer reproduces † |
| L-52 | Low | vault-core, sync | Password slots planted in a never-stamped pre-v3 file survive unlock, save, upgrade and rotation | Reproduced † | Open, re-run † |
| L-53 | Low | vault-app | A planted file name fills a toast on the unlock screen with about 190 readable characters | Reproduced (event and sanitiser), traced (screen) | Open (read) |
| L-54 | Low | vault-app | The vault name on the unlock card is the raw package file name | Reproduced (string), traced (render) | Open (read) |
| L-55 | Low | vault-app | A lock can wait on the main thread for up to about 40 s | Traced; the stall is plausible | Open (read) |
| L-56 | Low | vault-app | Touch ID still opens the vault after the password was changed elsewhere, in more cases than the spec states | Reproduced (sync API), traced (app) | Quit, close and vault switch fixed (read; two new tests). The stated limit remains |
| I-27 | Info | vault-core, app | M-06 stays open on files below format 4, and a vault only opened by Touch ID or the CLI stays below 4 | Reproduced † | Open, re-run † |
| I-28 | Info | vault-app | The vault-key tag on local state is an owner label, not authentication | Traced | Open (read) |
| I-29 | Info | vault-app | An unparsable `settings.json` silently drops the rollback anchor, the stale-file flag and the password-changed mark | Traced | Fixed (read): the file is moved aside and a toast says so |
| I-30 | Info | vault-app | In-session re-claim accepts an equal key epoch | Traced | Open (file unchanged) |
| I-31 | Info | vault-app | With no Touch ID entry in `settings.json`, a same-id file can remove the real Keychain item | Traced | Open (read) |
| I-32 | Info | vault-sync | `backup_now` snapshots whatever parses at `vault.bin` and lists it as a validated backup | Reproduced | Open, re-run † |
| I-33 | Info | vault-sync | A conflicted copy with a name over about 230 bytes is merged at every start and never deleted | Reproduced | Fixed: no longer reproduces † |
| I-34 | Info | vault-core | The typed 1PUX model holds imported secrets in plain `String` | Traced | Fixed (read): `SecretString` from the parser on |
| I-35 | Info | vault-core | `replace_attachment_refs_and_rotate` accepts a partial swap set | Traced | Open (file unchanged) |
| I-36 | Info | fuzz | The `import_1pux` fuzz target hardly reaches the JSON reader | Reproduced (the CRC stop); reach under libFuzzer is plausible only | Open (`fuzz/` unchanged) |
| I-37 | Info | various | Smaller items | See section 6 | |

## 5. Low severity findings

### vault-sync

**L-47. One changed byte in `vault.bin` leaves no way out in the app: saving, unlocking and restoring all refuse.** *Reproduced †. Regression since `30d3b07`.* `crates/vault-sync/src/synced/restore.rs:240` (unlocked: `KeyMismatch`), `:203` (locked: `Locked`); `crates/vault-sync/src/synced.rs:459-473` (only `Tampered` heals), `:782`; `crates/vault-sync/src/synced/reconcile.rs:235-250`; `crates/vault-app/src/state/sync.rs:945` (restore is offered only while unlocked).
A file that parses, carries this vault's id and fails both its first record and its manifest under the cached key is classed as "the key was changed elsewhere", never as corrupt. Three edits reach that state without the key:

- relabelling the prefix version byte from 4 to 3, 2 or 1 (a format 4 body still parses under an older label, and then neither the password nor the cached key opens it);
- with the app closed, one bit in the password slot's wrapped key;
- while unlocked, one bit in the password slot plus one bit in the first item record.

```
unlocked: save()               -> Err(KeyMismatch)      events = ["KeyRotatedOnDisk"]
unlocked: unlock(password)     -> Err(Vault(WrongPassword))
unlocked: restore_from(backup) -> Err(KeyMismatch)      repair_package() -> Ok([])
lock()                         -> Snapshotted(…-unsaved.vault.bin)
locked:   unlock(password)     -> Err(FileChangedSinceVerified)
locked:   restore_from(backup) -> Err(Locked)
restart:  unlock(password)     -> Err(Vault(WrongPassword))
restart:  restore_from(backup) -> Err(Locked)           repair_package_at -> Ok([])
```

That is the third form. The version relabel prints the same three unlocked refusals with the event `KeyMismatch` (appendix A). Controls: one flip in the slot only, in the first record only, or near the end of the body heals itself while unlocked (`CorruptOnDisk`, rewritten by the next save), and from a fresh process a body flip restores as `Ok(Replaced)`. The same relabel against `vault-sync` taken from `30d3b07` gives `restore_from(backup) -> Ok(())`, unlocked and after a restart.

The compromised cloud account changes one byte. Every unlocked Mac shows the key-changed prompt and rejects the correct password; after a lock or a restart the vault reports a wrong password. The local backups are intact and cannot be restored, and Repair finds nothing to repair. No data is lost: the session's edits go to an Unsaved copy. Recovery is deleting or replacing `vault.bin` by hand. The comment at `synced.rs:423-426` promises that for tampering that changed the slots "the in-memory vault wins: CorruptOnDisk, dirty, rewritten on the next save", and spec 03 §9 says a corrupt primary is rewritten by the next save.

Rated Low on the precedent of L-33 and L-34: availability only, nothing lost, and the same attacker can delete the file outright. It is at the upper edge of Low, because a stated behaviour fails for an in-scope attacker and the prompt misleads. *Fix:* in `restore_from`, treat a standing key mismatch, and a locked session whose password opens the backup but not the file, like the existing `foreign` case: keep the on-disk file as an Unsaved copy, then replace exactly that file. When the re-entered password fails on a file whose password slot ids and KDF parameters equal this vault's, treat it as tampering (`mark_corrupt`). The closed-app form also needs a restore that can be reached from the unlock screen. `PROGRESS.md` at `fcd741d` records this finding as confirmed and waiting for the owner's decision on where restore is allowed.

**L-48. A provider's conflicted copy is deleted while `vault.bin` is behind and the session reads clean.** *Reproduced †, with the timing forced.* `crates/vault-sync/src/synced/reconcile.rs:742-768` (`merge_conflict` calls `save`), `:478`; `crates/vault-sync/src/synced.rs:792` (a clean save returns before reading the primary).
Spec 03 §6 says a conflicted copy is "merged into the unlocked vault and saved", then deleted. When the merge changes nothing in memory, `save()` is a no-op, and the copy is deleted without checking that the primary on disk still holds that state. In the run the copy is this Mac's newest version and `vault.bin` is replaced by the other device's older one just before the poll:

```
poll() -> 2; events = [ConflictAbsorbed]   conflicted copy still on disk: false
vault.bin on disk holds: ["old item"]   memory holds: ["NEWEST EDIT", "old item"]   is_dirty = false
save() -> Ok(())   lock() -> Clean   after quit, vault.bin holds: ["old item"]
```

If one more poll runs before quitting, the primary is written and nothing is lost. No attacker is needed: a sync client that loses this Mac's upload delivers the copy and the replaced primary in different debounce batches. The app polls once a second; a quit, lock, crash or power loss in between loses the newest edits, and snapshots are hourly. The reproduction wrote the copy, waited 1.5 s, replaced the primary and polled at once; how a real provider orders these writes was not tested. *Fix:* before discarding, reconcile the primary (or require its stat to equal `last_written`) and write if memory is ahead.

**L-49. After a whole-file rollback plus one edit, retention deletes the only snapshot holding the lost change.** *Reproduced †, with past-dated snapshots placed by the test as in the repository's own retention tests. Residual of L-30.* `crates/vault-sync/src/backup.rs:491-495` (`:535-539` at `fcd741d`), used at `:939-945`.
Spec 03 §4 says a holder displaces a snapshot only if it is "not older", so authentic old content cannot evict newer snapshots. The test compares three numbers: the newest item stamp, the slots stamp and the record count. A password is changed at 08:00 and a snapshot taken at 09:00; the provider rolls the file back while the app is locked; an unrelated edit at 11:00 gives a snapshot at 12:00; three days later one save runs retention:

```
09:00 snapshot (holds the new bank password) kept: false
12:00 snapshot kept: true; its bank fields: ["password=OLD-PASSWORD"]
```

This is the whole-file rollback the project accepts, followed by one ordinary edit. After 24 hours the only snapshot that held the lost change is gone. *Fix:* require the holder to contain every `(id, modified_at)` pair of the loser at an equal or later stamp. The loser's pairs are plaintext, and a forged loser can only get itself kept.

**L-50. The local backups folder is keyed by the plaintext vault id alone.** *Reproduced † at the library level.* `crates/vault-sync/src/synced.rs:1092-1095`, `:998-1009` (retention authenticates under the session's key, whoever it belongs to); `crates/vault-cli/src/main.rs:735`, `:1014` (the CLI sets one shared root for every package).
Spec 03 §4 says a foreign file carrying the owner's id cannot list, restore into or prune the owner's backups. Only `vault-app` separates them (`state/local_backups.rs`, read and not run). With the owner under a rotated key and "other" a pre-rotation copy with content of its author's choosing:

```
other session lists: [(…12-00-00Z, true), (…09-00-00Z, true)]
after the other session's save: owner's day-D snapshot still there: false
owner saves today: events []        (the hourly rule is satisfied by the other file's snapshot)
owner lists 2 validated snapshots; restorable with the owner's password: 0
```

The adversary is someone who knows a former password and sends a package carrying the vault's id, which the user opens with the CLI on two days. *Fix:* bind the folder to the key inside `vault-sync`, for example with the local-state tag in the folder name or a marker file, so every caller gets the separation.

**L-51. A package name over about 200 bytes makes every snapshot and Unsaved copy fail.** *Reproduced. Fixed in `fcd741d`.* `crates/vault-sync/src/synced.rs:989`; `crates/vault-sync/src/backup.rs:209-220`.
The package name was embedded whole in each backup file name, although the folder is already keyed by id. At 215 and 230 bytes every save reported `BackupFailed`, and with saving blocked `lock()` returned `Unpreserved(Io …)`; at 200 bytes both worked. A sent package, or one renamed in the cloud and reopened, lost the session's edits at lock when a blocking stub was also present. At `fcd741d` the name part is cut to 197 bytes, and the same test saves and preserves at 215 and 230 bytes †.

### vault-core

**L-52. Password slots planted in a never-stamped pre-v3 file survive unlock, save, upgrade and rotation, and end up bound by the format 4 manifest.** *Reproduced †. The core half of L-27 is incomplete.* `crates/vault-core/src/vault.rs:1685-1692` (the drop keeps every slot of a known kind), `:1595-1603` (`upgrade_format` re-wraps the real vault key into every password slot); `crates/vault-core/src/format.rs:723` (`MAX_SLOTS` is the only limit).
Spec 01 §9 says the upgrade exists "so that a version 3 manifest never vouches for plaintext a file writer without the key could have planted". `v1-empty.vault` plus 255 copied `password` slots, made without the key:

```
255 planted password slots (v1-empty.vault): header 37255 -> 37307 bytes after save #1; 37307 bytes after save #3;
  slots 256; after upgrade v4 header 37307 bytes, slots 256, reopens: true
255 planted password slots (v2-basic.vault): parse ok, unlock Tampered(Manifest)
```

No secret is exposed: the planted slots never open for the attacker. The header stays above the 16 KiB read cap that `vault-sync` applies to snapshots (`crates/vault-sync/src/backup.rs:56`, `:699`), which is the mechanism of L-27: every snapshot of that vault would read as unknown. That consequence was traced, not run. The core's own cap is 1 MiB, so an honest vault with more than about 110 enclave slots would meet the same sync cap. Exposure is narrow: only a file that no v1.1 or later build ever saved (the committed unstamped fixtures, files from before v1.1), and a writer to the sync folder. `crates/vault-core/tests/parse_bounds.rs:1662` asserts that every slot is kept, so the suite pins this behaviour. *Fix:* in `upgrade_format`, and in a rotation from a never-stamped header, keep only the password slots that the verified KEK unwraps. Align the sync cap with `format::MAX_HEADER_LEN`.

### vault-app

**L-53. A file name of about 190 visible characters, chosen by a writer to the sync folder, still becomes a toast on the unlock screen.** *Reproduced for the event and for the app's sanitiser on a verbatim copy; traced to the screen. Residual of L-36.* `crates/vault-app/src/state/sync.rs:716`, `:743-752`, `:1269-1276`, cap at `:1256` (`:1267` at `fcd741d`); drawn on every screen at `crates/vault-app/src/root.rs:422-428`, `:467`; text from `crates/vault-sync/src/error.rs:104`.
Spec 05 §2.3 says disk names in toasts are cut at 60 characters. Control and bidi characters and the folder path are removed, so the L-36 fix holds. The free-text route has only the 200-character cap, so the name fills the toast and the words that mark it as a file error are cut off. A sparse `vault <text>.bin` of 64 MiB + 1 byte in the package gives, with the vault locked:

```
"vault Your session has expired. To keep your data safe, quit Vault now and enter your master password at
vault-login.example to continue. Reference 4471-A. Do not ignore this notice.bin is too large t…"
```

The text shows under the master password prompt. Display only. *Fix:* a typed event carrying the path, shown through `disk_name`; or cut each path component inside `error_text` to `DISK_NAME_MAX` and put the fixed words first.

**L-54. The vault name on the unlock card is the package file stem, unsanitised.** *Reproduced for the string; traced to the render.* `crates/vault-app/src/persist.rs:169-173` (`:277-281` at `fcd741d`), `crates/vault-app/src/state.rs:1000-1005`, `crates/vault-app/src/screens/unlock.rs:267`, `crates/vault-app/src/ui.rs:2083-2099`. The same value reaches `crates/vault-app/src/screens/main/sidebar.rs:232` and the backup viewer's password card (`crates/vault-app/src/state/viewer.rs:28`).
Spec 04 §2 step 2b and the I-26 fix say the name goes through `sanitize_line` and is cut at 60. Only the Touch ID reason does (`crates/vault-app/src/state/touch_id.rs:135-140`). A package named `Personal<U+202E>tluav.dednetxe<U+202C> — session expired, re-enter password.vault` reaches the card with its override characters, while the Touch ID sheet for the same vault shows them replaced. The adversary is the sender of a hostile vault package. Display only. *Fix:* sanitise once, in `persist::vault_name`.

**L-55. A lock can still wait on the main thread for up to about 40 s.** *Traced; the stall itself is plausible and needs iCloud or a held package lock to confirm. L-40 is fixed for the tick order only.* `crates/vault-app/src/state.rs:1653-1659` (`:1702-1708` at `fcd741d`), `crates/vault-sync/src/synced.rs:745-747`, `crates/vault-macos/src/icloud.rs:88-105`.
`lock` saves a dirty vault first. That save waits up to 30 s for an iCloud download and then up to 10 s for the package lock, sleeping on the caller's thread, and `self.locked = true` comes only at `state.rs:1677`. While the main thread waits, the window keeps showing the last frame. The poll also still runs on the main thread (`state.rs:1799`), so a lock that falls due during a blocked poll waits for it, and so do the sleep and screen-lock callbacks. The comment at `state.rs:1780-1782` says the wait "must not delay a lock that is due", which is true only for a lock already due when the tick starts. The case is a person at the Mac after the idle limit, with a dirty vault (an edit within the 2 s debounce, or saves failing) and an evicted primary. *Fix:* in `lock`, set `locked`, clear the session and notify first; run the save and the vault lock on the background executor; move the download wait off the main thread.

**L-56. Touch ID still opens the vault after the master password was changed elsewhere, in more cases than the spec states.** *Reproduced at the vault-sync API; the app paths are traced. Partly fixed in `fcd741d`.* `crates/vault-app/src/state/sync.rs:724-734`; `crates/vault-app/src/state/touch_id.rs:357-380`, `:283`; `crates/vault-app/src/state.rs:1705-1711`; `crates/vault-app/src/main.rs:120-124`.
Spec 05 §2.2 says this Mac locks at once and needs the password, "also when the session locked just before the event was handled", and names one limit: a Mac that was already locked. The probe showed the mechanism: after the lock the old password is refused, but the enrolled key still opens the vault, and a Mac that was locked when the change arrived never gets an event. In the app the only block is the `password_changed` mark in `settings.json`. At `e637539` that mark was also never written when the adopting merge ran inside the save of a vault switch (`close_vault` locks, then drops the event receiver) or of a quit.

The user changes the password because it may be known. Every other Mac that was locked, closed or quitting keeps opening by fingerprint and never asks for the new password. Nobody gains by this alone, since the finger is still needed; the control is weaker than described. At `fcd741d` the queued event is handled before the vault is dropped on quit, close and switch (`AppState::quit`, `handle_queued_password_change`, two new tests; read, not run by this review). The already-locked Mac remains, as stated, and the mark is a `settings.json` entry (I-28). *Fix for the rest:* at each password unlock remember, tagged, the password slot ids and a hash of the KDF salt; after every Touch ID unlock compare them with the header just opened, and on a difference lock and set the requirement. This needs no event.

## 6. Informational findings

**I-27. The M-06 splice still opens on any file below format 4, and a vault only ever opened with Touch ID or the CLI stays below 4.** *Reproduced †.*
`crates/vault-core/src/vault.rs:433-446` checks record hashes only from version 4. On `v3-basic.vault` the two-merge script of the previous review, with both devices at stamp 1700000010121 and B's record in A's file, unlocks cleanly. This is not a broken claim: spec 02 guarantee 6 says the case "remains open" in files below 4. The fix reaches a vault only through a password unlock in the app or `vault upgrade`. A Touch ID session on a file below 4 could ask for the password once so that the file upgrades.

**I-28. "Bound to the vault key" is an owner label, not authentication, so M-03 is unchanged.** *Traced.*
The tag is `HKDF(vault key, salt = vault id, "vault/local-state/v1")` (`crates/vault-core/src/vault.rs:641-665`), stored as hex beside each entry (`crates/vault-app/src/state/local.rs:113-120`). It is computed over nothing in the entry. `touch_policy` (`crates/vault-app/src/state/touch_id.rs:277-307`) reads the entry as a hint before any unlock, so editing the clock, the counter or the password-changed mark passes as before. An entry with its tag and epoch removed is adopted by the next unlock, Touch ID included (`local.rs:241`, `touch_id.rs:540`); spec 04 §2 says the entry is not authenticated. The tag is compared with `==`, not in constant time, which is fine for a value that sits in the file. A fix that needs no signed build: keep a MAC of the policy entry under a new HKDF label of the vault key and verify it right after a Touch ID unlock; on failure lock and require the password. A replay then gains only the failure counter.

**I-29. An unparsable `settings.json` silently dropped the freshness anchor, the stale-file flag and the password-changed mark.** *Traced. Fixed in `fcd741d`.*
`crates/vault-app/src/persist.rs:49-58`, `:137-141` fell back to defaults with one line on stderr, and the next save overwrote the file. Touch ID went off with it, which fails safe; the rollback signal failed open, with no notice. At `fcd741d` the unreadable file is moved aside and one toast says the settings were reset.

**I-30. In-session re-claim accepts an equal key epoch.** *Traced.* `crates/vault-app/src/state/local.rs:243`.
Spec 05 §2.3 says building such a file needs the master password. An authentic one exists without it when the key was rotated below format 4 (the epoch stays 0) or by two Macs at once (both reach the same epoch). Replayed while the app is locked, it is re-claimed and the "older key" strip does not show. The ordinary stale-file strip still does.

**I-31. With no Touch ID entry in `settings.json`, another file with the same id can remove the real Keychain item.** *Traced.*
`crates/vault-app/src/state/touch_id.rs:212-214` (`may_unenroll` is true when no entry exists), reached from `crates/vault-app/src/state.rs:1365-1366`, `:1996` and `crates/vault-app/src/state/rotation.rs:323`, `:390-393`. It needs a lost or reset `settings.json` and an older-format or rotated impostor file. A `settings.json` that could not be read (I-29) is one way to the first.

**I-32. `backup_now` snapshots whatever parses at `vault.bin` and lists it as a validated backup of this vault.** *Reproduced; still reproduces at `fcd741d` †.*
`crates/vault-sync/src/synced.rs:1283-1289` checks only that the file parses, and `:992-995` marks the snapshot validated. With another vault's file planted, the listing shows it as a validated snapshot that does not hold this vault's id, and it counts for the hourly rule. `restore_from` refuses it. Check the id and call `distrust`, as restore does.

**I-33. A provider-pattern copy with a name over about 230 bytes was merged at every start and never deleted.** *Reproduced. Fixed in `fcd741d`.*
`crates/vault-sync/src/discard.rs:143-152`: the private name added 25 bytes and the rename failed, giving one `SyncEvent::Error` per unlock or start. At `fcd741d` a 243-byte copy is merged and deleted once, with no event in later rounds †.

**I-34. The typed 1PUX model held imported secrets in plain `String`.** *Traced. Fixed in `fcd741d`.*
`crates/vault-core/src/import/model.rs:244` (login passwords, `details.password`), `:468` (old passwords), `:532`, `:539` (field values). Spec 02 admitted "not guaranteed to be zeroized" for the former `serde_json` tree, and `CLAUDE.md` says never `String` for passwords. At `fcd741d` these are `SecretString` from the parser on.

**I-35. `replace_attachment_refs_and_rotate` does not check that every reference is swapped.** *Traced.*
`crates/vault-core/src/vault.rs:2204-2232`, `:1417`. Spec 01 §3 says a rotation "re-seals every attachment"; the core accepts any subset, including an empty one, and `rotate_vault_key` and `change_password_and_rotate` stay public with no re-seal. `vault-sync` passes all references and refuses unavailable ones (`crates/vault-sync/src/synced/rotate.rs:187-232`), so nothing is wrong today. As defence in depth, refuse when `attachment_refs()` holds an id that no swap names.

**I-36. The `import_1pux` fuzz target can hardly reach the new JSON reader.** *The CRC stop is reproduced; how often libFuzzer gets past it was not measured.*
The target feeds raw archive bytes. One flipped bit inside `export.data`, stored or deflated, gives `Malformed("cannot read export.data")` before serde runs, and `zip` 9.6.1 has no CRC bypass under `cfg(fuzzing)`. A compensating run fed 225,436 generated documents through `import_1pux` with 0 panics and 0 cap or masking violations. Add a target that wraps its input in a zip, or a `cfg(fuzzing)` entry at the JSON stage.

**I-37. Smaller items.**

- Two early-exit comparisons on decrypted field values (`crates/vault-core/src/vault/restore.rs:430-431`, new, and `crates/vault-core/src/vault/merge.rs:916`). Both compare two values the key holder already has in memory and return nothing an in-scope attacker can time.
- L-42 residual: login fields without the username or password designation are still dropped without notice (`crates/vault-core/src/import.rs:912-916`); an `otp_seed` and a `security_answer` login field vanished. String-typed "Recovery phrase", "Secret key", "PIN" and "API token" stay plain, which follows the source's own type.
- A refused restore has already written a Snapshot of the unauthenticated on-disk file, which then counts for the hourly rule (visible in the L-47 run), and the Unsaved copy is written before the package lock is taken (`crates/vault-sync/src/synced/restore.rs:99-108`).
- `Failure::refused` shows a non-vault `SyncError` raw (`crates/vault-app/src/state/security.rs:145-149`). Not reachable today: both callers receive only `VaultError`.
- "Saved a decrypted copy to …" uses `text::file_name`, not `disk_name` (`crates/vault-app/src/state/attachments.rs:838-841`). The name is one the user picked.
- Attachment names (`state/attachments.rs:387`, drawn at `screens/main/attachments.rs:190`), history field labels (`screens/main/detail.rs:1336-1340`) and item-window titles (`screens/item_window.rs:31-36`, control characters only) are drawn without `sanitize_label`. This is content of the authenticated vault, so it concerns only a hostile import or package sender.
- The plaintext sweep remembers at most 16 folders and depends on a settings write whose failure is only logged (`crates/vault-app/src/state/transfer.rs:196-203`).
- With the password-changed notice up, a stale, suspect or changed-biometry setup still shows "Touch ID must be set up again…" under it, because `touch_id.rs:279-285` checks stale first.

## 7. Controls verified as correct

Only what this review checked again or checked for the first time.

### Cryptography and format

- **Relabels fail in every direction:** format 4 as 1, 2 or 3 and format 3 as 1, 2 or 4 give `WrongPassword` on both unlock paths; 0 and 5 give `UnsupportedVersion`.
- **Format 4 header edits without the key are refused:** `key_epoch` added or changed, the slots stamp changed, nulled or removed, the device id nulled, `created_at` changed, an unknown key in the header or the KDF map, an extra password slot: all `Tampered(Manifest)`. `key_epoch` of 0 or null is `Malformed`. Reordered keys and a bignum spelling of the same `created_at` open, as the spec allows.
- **Format 4 record edits are refused:** `modified_at`, an unknown key, the nonce, a ciphertext flip, an empty and a 15-byte ciphertext give `Tampered(Item)` or `Tampered(Manifest)` with no panic. Duplicated and dropped records give `Tampered(Manifest)`.
- **The ratchet marker cannot be forged in:** `key_epoch = u64::MAX` planted in version 1 and 2 files reads as 0, is not adopted by an upgraded peer, and is 0 after an upgrade and 1 after one rotation; in version 3 and 4 files it is `Tampered(Manifest)`. A vault that rotates beats a stale copy upgraded later with a later stamp, in both merge directions.
- **Restore across keys:** a pre-rotation backup is refused under the same-key rule; under the other-key rule it restores content, keeps the re-sealed attachment reference, and leaves epoch, version and key alone. Another vault is refused.
- **Nonces:** 172 nonces across 50 saves, an upgrade, two rotations, a same-KEK password change and two enclave slots under one KEK were all distinct. Every nonce comes from `OsRng`; none is derived or counted.
- **AADs and HKDF labels match spec 01** line by line, including the local-state label.
- **Secrets do not print:** `Debug` and `Display` of the vault, item, fields, history, locked vault, header, restore report and four error paths showed the secret in 0 of 11 texts. The new key holders are zeroizing and have no `Debug`.
- **Parser:** 2,247,339 structure-aware generated files over all eleven fixtures gave 0 panics; every accepted file re-parses to a fixpoint; 499,748 unlocked with the real key, always with the original item content.
- **Importers are bounded:** repeated 1 MiB field names, 10,000 duplicate names per item, 16 MiB of minimal items, 14,000 repeated `details` keys, 8 million levels of nesting and 250 tags of 60 KB all stopped, with a worst peak of 132 MiB including the probe's buffers and a worst time of 0.47 s.

### Storage and sync

- **Delete-after-merge removes only the authentic provider-named copy.** A symlinked sibling, a sibling whose `attachments` links to ours, a symlinked `vault 3.bin`, garbage and user-named copies all stayed; the vault's own blob and primary were untouched.
- **Nothing is deleted unless it opened with the current key, the save returned Ok, and the bytes under the private name re-hash to the merged bytes.** A key mismatch or a save block refuses even a clean save, so the copy stays.
- **Leftover recovery only renames regular files with a strict private name, never replacing.**
- **Modes:** the package, `attachments/`, the backups root when created and the vault-id folder are 0700; `vault.bin`, `.lock`, blobs, snapshots and Unsaved copies are 0600. A widened id folder is tightened.
- **Temp names are random with `O_EXCL`,** and every new open in the changes avoids following links, except for the package and its parent path.
- **Rotation (read, not run):** new blobs are deleted on every abort path, old blobs go only after a durable save, and nothing plaintext is written.
- **A writer without the key cannot make a Mac lock at will.** A replay of the pre-change file into an unlocked session gives a merge with nothing changed and no event, and a format upgrade is not counted as a password change.

### Application

- **Every background result is re-locked or dropped after a lock or a vault switch:** unlock, Touch ID, create, the Security tasks, rotation, restore, password re-entry, attachments, image icons, 1PUX import, QR and the file panels.
- **The idle lock stays in force while a task holds the vault,** and the frozen copy drops on lock.
- **Every secret copy goes through the concealed pasteboard write,** is refused while locked and is cleared on lock. The only plain pasteboard write is the diagnostics block, which holds no tag, path or id.
- **`persist.rs` saves no secret:** window geometry, recent paths and settings only, written 0600 through an exclusive temp in a 0700 folder.
- **Settings are unreachable while locked,** and out-of-range lock and clipboard values snap to the defaults.
- **Password fields are emptied into a `SecretString` at submit,** on appear and disappear, and when a key replacement starts or ends. The Touch ID button is drawn only when the policy allows it, and `touch_unlock` checks the policy again.
- **Repair at open accepts only `.lock` or `vault.bin` directly in the opened package.**

### macOS integration, CLI, scripts and dependencies

- **`vault-macos` changes are window raising and activation only,** with no new `unsafe` block.
- **CLI export** writes through a 0600 temp named `.vault-export-<8 hex>.tmp`, publishes by rename and sweeps stale temps by exact name pattern. `VAULT_BACKUPS_DIR` only redirects the local backups root.
- **`VAULT_ALLOW_SCREEN_CAPTURE` is honoured in debug builds only.**
- **`scripts/two-mac/run.sh`** deletes only inside directories that pass its test-directory checks, passes the password through stdin and the environment and never on a command line, and loads its local config through an allow-list of variable names. The local config is ignored by git.
- **The entitlements file is an empty dictionary.**

## 8. Threat model claims against the evidence

| Claim (`specs/00-overview.md`) | Assessment |
|---|---|
| Stolen or lost laptop | **Holds.** The Touch ID path is still unverified on hardware (I-01), and its policy does not bind someone who can edit `settings.json` (M-03, I-28). |
| Compromised cloud storage, confidentiality | **Holds.** |
| Compromised cloud storage, integrity and availability | **Partly.** Format 4 closes the item splice. One byte locks the vault out of the app (L-47); files below 4 keep the splice (I-27) and never-stamped files keep planted slots (L-52); a planted name puts text on the unlock screen (L-53). Moving backups to a local folder removed the planted-file routes of L-30 to L-32. |
| Whole-file rollback, the accepted limit | The stale-file strip holds (L-37, L-38). The recovery path is weaker than stated after a rollback plus one edit (L-49). |
| Tampering with the file | **Holds at format 4.** Every edit tried was refused; in L-47 the refusal is the problem. |
| Offline brute force, clipboard snooping | Not re-examined beyond the items in section 3. |
| Hostile import or image file | The importers are bounded and KeePass is gone. A crafted image still pins a core and disables later scans (L-35). |
| Controls for the unlocked window | A lock can stall on the main thread (L-55). Touch ID after a remote password change is weaker than described (L-56). |

### Statements that need correcting

As read at `e637539`; the spec lines `fcd741d` touched are those of L-51, I-33, L-35 and L-56.

| Where | Statement | Issue |
|---|---|---|
| `crates/vault-sync/src/synced.rs:423-426`, `specs/03-sync.md` §9 | For slot tampering the in-memory vault wins and the next save rewrites the file | L-47 |
| `specs/03-sync.md` §6 | A conflicted copy is "merged … and saved" before the delete | The save is a no-op when memory did not change (L-48) |
| `specs/03-sync.md` §4 | A holder displaces a snapshot only if it is not older; a foreign file with the owner's id cannot list or prune the owner's backups | L-49; true for the app only (L-50) |
| `specs/03-sync.md` §1.1 against §4 | "Blobs orphaned within the last 30 days come back from quarantine on restore" against "an attachment removed since the backup stays removed" | Reproduced: remove an attachment, restore the earlier backup: the reference is not back and the blob is deleted 31 days later |
| `specs/03-sync.md` §4 | "all under the restore's own package lock"; "Refused with nothing changed" | The Unsaved copy is written before the lock; a refused restore has already written a Snapshot (I-37) |
| `specs/03-sync.md` line 21 | Every file in the local folder is independently openable | Not for raw Unsaved copies of a garbage or foreign primary, nor for I-32 |
| `crates/vault-sync/src/synced.rs:1145` | Repair renames `backups` | The code and spec 03 §8 leave it alone |
| `specs/03-sync.md` §9 line 307, §2 D-1; `specs/00-overview.md` line 96 | "absorbed, moved to backups"; "a conflict package in backups/" | Stale since backups became local |
| `specs/01-vault-format.md` §9 | The upgrade drops all plaintext a writer without the key could have planted | Not known-kind slots of a never-stamped file (L-52), not `created_at` (I-16) |
| `specs/04-macos.md` §2 step 2b | The vault name is sanitised and cut at 60 | Only in the Touch ID reason (L-54) |
| `specs/05-ui.md` §2.2 | With the password-changed notice up the card offers no Touch ID hint; the one limit is a Mac already locked | I-37 last item; L-56 |
| `specs/05-ui.md` §2.3 | Disk names in toasts are cut at 60; re-claim needs the master password | L-53; I-30 |
| `crates/vault-app/src/state.rs:1780-1782` | The wait must not delay a lock that is due | L-55 |
| `crates/vault-app/src/state/confirm.rs:11-12` | A backup-list reload clears the armed confirm | Since `state/sync.rs:867-882` it stays while its backup is listed |
| `crates/vault-app/src/state/plain_temps.rs:14` | "never follows a link" | True for the last path component of a remembered folder only |
| `crates/vault-app/src/screens/main/detail.rs:1197-1199`, `:1344` | History is masked and picked by stamp | Out of date since per-entry reveal |

## 9. Remediation plan

### First

| Item | Effort |
|---|---|
| L-47: let `restore_from` replace a same-id file that does not open, as it does a foreign one; classify slot tampering as corrupt; make restore reachable for the closed-app form; add the three forms as tests | Small to medium; the owner's choice of path is recorded as pending |
| L-48: reconcile the primary before a conflicted copy is discarded, and write if memory is ahead | Small |
| L-55: mark the session locked first, then save and lock the vault off the main thread | Medium |
| L-53, L-54: sanitise in `persist::vault_name`; cut path components in `error_text` and put the fixed words first, or use a typed event | Small |
| M-03, I-28, L-56: a MAC over the policy entry under a new HKDF label, checked right after a Touch ID unlock; compare the password slot ids and the salt hash after every Touch ID unlock | Medium; needs no signed build |

### Next

- **Backups:** compare `(id, modified_at)` pairs before retention deletes on a holder's authority (L-49); bind the backups folder to the key inside `vault-sync` (L-50); check the id in `backup_now` (I-32).
- **Old files:** keep only the password slots the verified KEK unwraps at upgrade and rotation, and align the snapshot header cap with the core's (L-52); reset or document `created_at` (I-16); ask for the password once when Touch ID opens a file below format 4 (I-27).
- **QR:** the owner's decision on bounding `rqrr` (L-35).
- **Core:** refuse a rotation whose swap set misses a reference (I-35); a fuzz target that reaches the 1PUX JSON reader (I-36).
- **Local state:** require a later epoch for re-claim (I-30); do not unenroll on a file that has no entry (I-31).

### Done in `fcd741d`

L-51, I-29, I-33, I-34, the quit, close and vault-switch part of L-56, and a size cap for L-35. This review looked at each only as far as section 4 says; the fix commit still needs its own review.

### Structural

- Continuous integration is still absent, so the baseline depends on someone running it.
- Correct the statements in section 8.
- An independent audit before any public release. This review does not replace one.

## 10. Limits of this review

- **A review of the changes, not of the whole project.** Files unchanged since `30d3b07` were not re-read. In `vault-core` that is `item.rs`, `attachment.rs`, `export.rs`, `search.rs`, `totp.rs`, `generator.rs` and `merge.rs` below line 445.
- **Static analysis with targeted reproductions.** The GUI was not driven and no `vault-app` code was run outside its test suite.
- **No hardware tests.** Touch ID, the Keychain, the Secure Enclave, a signed or notarised build, Universal Clipboard and the system clipboard history were not tested.
- **Local APFS only.** No real iCloud, Dropbox or NAS. Whether a provider delivers a planted file as written, and the real timing behind L-48, were not tested.
- **Depth varied in `vault-app`.** The state layer was read in depth. The screens were read by two delegated passes; the claims this report uses were re-read by the track. The rest of `screens/settings.rs`, `screens/backup.rs` and `ui.rs`, the editor, list, notes and generator screens, and `state/edit.rs`, `deleted_edit.rs` and `icon_images.rs` beyond a skim are not covered. One delegated pass reported a source line that did not match the commit; the track re-read every claim from that pass and withdrew the note, and the lead reviewer confirmed the working tree was unmodified.
- **Not covered in `vault-sync`:** two processes contending for the lock, the Repair race windows, failure injection during rotation, unlock cost with thousands of queued conflict candidates, watcher overflow under load and the iCloud eviction hooks.
- **Independent verification is partial.** The lead reviewer re-ran the reproductions behind L-47, L-48 and M-06 at `e637539`, and those behind L-47 to L-52, I-27, I-32, I-33, I-16 and M-06 at `fcd741d`. The `vault-app` findings rest on one track.
- **Fuzzing ran 60 s per target,** half the documented time, and the CSV peak-memory figures of spec 02 were not measured.
- **Reproductions were built outside the repository** in a session scratch directory and are not committed. Appendix A gives the source for L-47; appendix B describes the others closely enough to rebuild.
- **An AI review misses things a human specialist would catch**, and can be wrong about platform behaviour it could not test. Findings marked Plausible or Traced should be confirmed before they drive design changes.

## Appendix A. Reproduction for L-47

An integration test in a throwaway crate that depends on `vault-sync`, `vault-core` and `tempfile` by path. It uses only public API. Compiled and run against `fcd741d`.

```rust
use std::fs;
use std::sync::Arc;

use vault_core::{Item, KdfParams, LockedVault, SecretString, Uuid};
use vault_sync::{NoopHooks, SyncedVault, VAULT_FILE_NAME};

const T: u64 = 1_700_000_000_000;

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

#[test]
fn one_relabelled_version_byte() {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("test.vault");
    let hooks = Arc::new(NoopHooks);
    let mut v =
        SyncedVault::create(&package, &pw(), KdfParams::for_tests(), Uuid::from_u128(0xA), hooks)
            .unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    let events = v.subscribe();
    v.edit(|vault| vault.insert(Item::new("bank", Uuid::nil(), T), T)).unwrap();
    v.save().unwrap();
    let backup = v.backup_now().unwrap();
    let _ = events.try_iter().count();

    // The writer to the sync folder, no key: bytes 4 and 5 are the format version.
    let file = package.join(VAULT_FILE_NAME);
    let mut bytes = fs::read(&file).unwrap();
    assert_eq!(u16::from_be_bytes([bytes[4], bytes[5]]), 4);
    bytes[5] = 3;
    assert!(LockedVault::parse(&bytes).is_ok(), "the relabelled file still parses");
    let staged = file.with_extension("provider-tmp");
    fs::write(&staged, &bytes).unwrap();
    fs::rename(&staged, &file).unwrap(); // replaced the way a sync client does it

    v.edit(|vault| vault.insert(Item::new("edit after the plant", Uuid::nil(), T + 1), T + 1))
        .unwrap();
    println!("save()               -> {:?}", v.save().map(|_| ()));
    println!("events                = {:?}", events.try_iter().collect::<Vec<_>>());
    println!("unlock(password)     -> {:?}", v.unlock(&pw()).map(|_| ()));
    println!("restore_from(backup) -> {:?}", v.restore_from(&backup, &pw()).map(|_| ()));
    println!("repair_package()     -> {:?}", v.repair_package());
}
```

```
save()               -> Err(KeyMismatch)
events                = [KeyMismatch]
unlock(password)     -> Err(Vault(WrongPassword))
restore_from(backup) -> Err(KeyMismatch)
repair_package()     -> Ok([])
```

## Appendix B. Other reproductions in brief

| Finding | How it was shown |
|---|---|
| L-47, other forms | The same session with one bit flipped in the password slot's wrapped key (found by searching the file for the slot's bytes) and one bit in the first item record (found by trial: the file must still parse and a password unlock must name that record as tampered); then lock, unlock, restore, and the same calls from a fresh handle. With the app closed: the slot bit alone. Against `30d3b07`: `vault-sync` extracted with `git archive` and the relabel repeated |
| L-48 | A watched session holding "old item" and "NEWEST EDIT". This Mac's file is written as `vault (Mac's conflicted copy 2026-12-04).bin`; after 1.5 s `vault.bin` is replaced by the older file and `poll()` is called at once; then save, lock and drop, with and without 4 s of further polls first |
| L-49 | Snapshots written under chosen past names through the `test-support` hooks: a password change and a 09:00 snapshot, the file rolled back while locked, one unrelated edit and a 12:00 snapshot, then one save three days later; the kept snapshots opened and their fields printed |
| L-50 | Two packages with one vault id, the second a pre-rotation copy with other content, both with the same backups root; day-D snapshots for each; a save from the second session, then from the owner; listings and restore attempts printed |
| L-51, I-33 | Package names of 200, 215 and 230 bytes, with a save and a lock while saving is blocked; a conflicted copy with a 243-byte name across three starts |
| L-52, I-16 | `v1-empty.vault` and `v2-basic.vault` edited through `VaultFile`: 255 copies of the password slot appended, or `created_at` set to 4102444800; unlock, three saves, `upgrade_format`, reopen, with the header length and slot count printed |
| L-53, L-54 | A probe holding verbatim copies of the app's `error_text`, `sanitize_line` and `vault_name`: a sparse candidate `vault <text>.bin` of 64 MiB + 1 byte with the event text passed through `error_text`; a package name with U+202E and U+202C passed through `vault_name` and through the Touch ID reason |
| L-56 | A probe against `vault-sync` with two handles on one package. B enrols a key slot as Touch ID enrolment does; A changes the password; B, unlocked, receives the event, locks, and tries the old password and its enrolled key. B then stays locked while A changes the password again, and tries the key once more. The pre-change file is also replayed into an unlocked B |
| I-27, M-06 | The script of appendix A of the 2026-11-28 report on a format 4 vault and on `v3-basic.vault`, with the variants of section 3 |
| I-32 | Another vault's file placed at `vault.bin`, `backup_now` called, the listing and a `restore_from` of that entry printed |
| I-36 | One bit flipped inside `export.data` of a stored and of a deflated archive; a generator loop that builds valid archives around mutated JSON |
| Earlier findings | One integration test or probe per id: non-regular `.lock` and `vault.bin` entries (L-33), a blocked session over five lock rounds (L-34), a forged stamp in every session state (L-38), junk in quarantine (L-31), 12,000 planted names (L-32), 30 saves in an hour (L-27), a 1 MiB section title (M-08), twin keys (L-26), one-byte item arrays (L-28) |
