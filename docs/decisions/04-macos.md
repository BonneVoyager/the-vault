# Decisions — 04 `vault-macos`: platform integration

History taken out of `specs/04-macos.md`. Format and rules: `README.md` in this folder.

## Introduction (dependencies)

- **2026-11-19** · spec aligned to code · The dependency list was aligned to the crate's `Cargo.toml`.
- **2026-11-21** · bug hunt L4 · The dependency list was completed.
- **2026-11-27** · bug hunt L2 · `block2` added to the list, for the open panel's completion handler (§3b).

## 1. Device identity

- **2026-12-11** · security review 2026-12-11 · The `device_id` file is read without following a symlink, without blocking, as a regular file only and capped at 64 bytes. Before, it was read whole and through links at every launch, so a named pipe planted there hung the launch.
- **2026-12-11** · owner decision · An entry that is not a usable id file is left exactly as it is and the process runs on a temporary random id, with one warning. Until then an unparsable file was overwritten with a new id. The consequence was stated then as "nothing is lost and the app does not say so".
- **2026-12-12** · On a volume without hard links the new file is put in place with a no-replace rename (`renamex_np`, `RENAME_EXCL`), so such a home folder should no longer get a throwaway id at every launch; where the rename is not honoured the outcome is the temporary id as before. Temp files left by a killed run are removed when the file is created. `device_id()` works the id out once per process. `device_id_is_temporary()` was added and the app shows it as one line in Settings (05 §2.5), which replaced "the app does not say so".

## 1b. Host facts

- **2026-11-12** · Section added: `os_version()` and `model_identifier()` for the Copy diagnostics block.

## 2. Touch ID convenience unlock

- **2026-11-01** · The biometry-change check moved from the deprecated `evaluatedPolicyDomainState` to `LAContext.domainState.biometry.stateHash` (macOS 15 API). The two are byte-identical, so earlier enrolments stayed valid.
- **2026-11-19** · spec aligned to code · Step 2a of the design: a Keychain item without `domain_state` (an older item) returns `BiometryChanged`, forcing a re-enrol.
- **2026-11-28** · security review 2026-11-28 I-26 · The vault name in the Touch ID prompt goes through `text::sanitize_line` and is cut at 60 characters.
- **2026-11-30** · security review 2026-11-28 L-39 · The policy entry is bound to the vault's key, not just its plaintext id: it carries the vault's `local_state_tag` and is read, reset or removed only for a session whose unlocked vault reproduces that tag.
- **2026-12-04** · owner decision 2026-12-04; security review 2026-11-26 M-03; security review 2026-12-04 I-28 and L-56 · "Authenticated policy entry". The policy state in settings.json was only a hint: editing the file passed. From then on the app wrote the entry, at every PASSWORD unlock (and at creation), together with the header's password slot ids, the hash of the KDF salt and `mac = local_state_mac(msg)` over the canonical CBOR encoding of the array `["vault/touch-policy/v1", vault_id, key_epoch, last_password_unlock_at, failed_attempts, boot_time or null, password_changed (bool), [sorted password slot ids], sha256(kdf salt)]`, and verified it right after every Touch ID unlock. Before an unlock the entry was still read as a hint, exactly as before. Failed Touch ID attempts kept being counted in the entry without a new MAC (the app has no key then); the count was therefore covered only up to the last password unlock. This replaced the earlier note in the policy list: "The policy entry itself is not yet authenticated (follow-up: keep it in the Keychain and compare `kern.bootsessionuuid` instead of boot times)."
- **2026-12-04** · security review 2026-12-04 I-31 · "Who may remove Keychain material". Before, a look-alike file with the same vault id could remove the real item when settings.json had no entry for that id.
- **2026-12-05** · spec aligned to code · "As built" notes on the authenticated entry: it is sealed at every password PROOF, not only at a password unlock; the failure counter is split into a sealed baseline (always 0) and a running count beside the entry; the sealed `password_changed` is always false; the sealed `boot_time` is covered but not compared; `sha256(kdf salt)` is over the header's 32-byte salt; the message is the ciborium encoding of the 9-element array, two vectors pinned; an entry written by an older build reads as not enrolled until sealed; a foreign session never seals; the two known mismatches in wording were accepted.
- **2026-12-05** · owner decision 2026-12-05, I-27 · Touch ID is offered and used only while the vault file's format label is known and is the current format version.
- **2026-12-07** · security scan 2026-12-05 finding 78; owner decision 2026-12-07 · "The seal covers this Mac's enclave slot id". Disable and the stale clean-up removed whatever enclave slot of the id named in settings.json the header held, so someone who could edit settings.json, without the key or the finger, could have this Mac remove another Mac's slot from the synced vault. The sealed message became the 10-element `vault/touch-policy/v2` array with the enclave slot id as its last element; this replaced the 9-element v1 message, which is no longer verified. The entry gained `seal_version` (2) and `slot_sealed`. A settings-only writer can no longer remove another Mac's slot.
- **2026-12-07** · owner decision 2026-12-07 · "Adoption at a Touch ID unlock" was kept: one seal is now written without a password proof. The alternative was no adoption and re-enrolling after the update; without it, Disable on a Mac enrolled before this build would leave its slot in the header until Touch ID was turned off and on again.
- **2026-12-11** · security review 2026-12-11 L-57 · "The seal covers only the header the proof covered". If a merge before the seal adopted another Mac's password change, the app used to seal the adopted header, after which only the unauthenticated `password_changed` mark in settings.json still asked for the new password, and deleting that mark let Touch ID open the vault. Now every sealing path subscribes to the sync events first and seals only for the header it proved. The lock's save and the Touch ID unlock had this guard already.
- **2026-12-22** · security review 2026-12-22 I-45 · Stated limit added: the `CFData` copies of the KEK that the Security framework hands back and takes in are released without being wiped.
- **2026-12-23** · spec aligned to code · The accepted mismatches in wording named two cases in which the first Touch ID unlock is refused once with the "changed on another Mac" notice: a restore that replaced the file with a backup whose password slots differ, "and after a password change on THIS Mac whose save was deferred". The second does not happen: the seal waits (`TouchUi::seal_pending`) and is written by the save that puts the changed header on disk, a later save or the lock's own, and while no save has written it the file keeps the old header, which the old seal still matches (test `deferred_password_change_is_sealed_by_its_save`, which ends in a Touch ID unlock without the notice; code and spec sentence both date from commit `326948f` of 2026-12-05). When that save ends on another Mac's header the seal is dropped and the notice is then accurate ("The seal covers only the header the proof covered"). The clause was removed; the restore case stays.
- **2026-12-23** · owner decision 2026-12-23; spec aligned to code · The policy list said the failure counter resets only on a password unlock. The app resets it at every password proof (each one seals the entry, and a seal starts the clock and both counters again), which is what "Authenticated policy entry" already said of the 7-day clock. The sentence now says "password proof". No weaker: every proof checks the master password against the vault.
- **2026-12-23** · security review 2026-12-23 I-47 · A Disable that a vault switch overtakes removes its policy entry. The task had removed the Keychain item and the enclave slot, and the closed arm skipped the entry's removal, so the next unlock offered Touch ID and it failed.
- **2026-12-24** · code review of the 2026-12-23 fixes · The rule for a Disable overtaken by a vault switch says when the entry goes: once the task succeeded (password checked, slot removed and saved where the seal covered it). It said "once its task has removed the Keychain item", but a failed Keychain removal is only logged and a failed save leaves the entry in place.

## 3. Pasteboard

- **2026-11-17** · security review 2026-11-17 · Every copy of a secret in the app goes through the concealed, this-Mac-only, auto-clearing path, including an input's own ⌘C/⌘X; every revealable master-password input refuses Copy and Cut.
- **2026-11-19** · spec aligned to code · Unknown-kind inputs get no reveal toggle, stay masked, and ⌘C copies nothing.
- **2026-12-05** · security scan 2026-12-05 finding 55; owner decision 2026-12-05 · "Leftover after a crash". The change count of our entry used to live only in process memory, so a crash, a kill or a power loss inside the window left the copied secret on the pasteboard. Each successful secret copy now writes the `clipboard.json` record, and the launch check clears a leftover entry.

## 3b. Screen capture (best effort)

- **2026-10-31** · `window::set_min_content_size_for_view` and `window::set_key_window_min_content_size` added.
- **2026-10-31** · `panel::choose_file_async` added, because gpui's path prompt has no type filter.
- **2026-11-27** · security review 2026-11-26 M-04 · The open panel was made non-blocking (`beginWithCompletionHandler` through `block2`). A `runModal` inside a main-dispatch-queue callback starved every other main-queue callback (the auto-lock tick, the clipboard-clear timer, redraws) until the panel closed, which is what M-04 was.
- **2026-12-07** · security scan 2026-12-05 finding 54; owner decision 2026-12-07 · Save panel (`panel::choose_save_path_async`, `panel::cancel_panel()`) added. Before, "Save decrypted copy…" used gpui's save prompt, which a lock could not close, so the attachment's decrypted file name stayed on screen in it.
- **2026-12-07** · The owner's eye check of the forced dismissal passed: a lock with the "Replace?" sheet up removes panel and sheet, leaves the file alone and frees the slot.

## 3c. QR scan from an image file

- **2026-11-26** · security review 2026-11-26 L-08 · Only content that starts with the PNG signature or the JPEG SOI marker reaches ImageIO, so the system decoder never sniffs the other formats it supports inside the unlocked process.
- **2026-11-27** · security review 2026-11-26 L-07 · The rqrr decode runs under `no_code_on_panic`: a decoder panic is reported as no code found instead of aborting the process. The spec gave no date; the sentence entered it with commit `076af4e` of 2026-11-27 (the review report gives the fix as 2026-11-26).
- **2026-12-04** · security scan 2026-12-04, L-35 · "Limits" written down: the pixel and side limits, and the stated limit that the rqrr decode is not time-bounded. L-35 was still open when the history was moved here.
- **2026-12-07** · security scan 2026-12-05 finding 65 · The capped reader follows no final symlink: a symlink is the error "could not read image: symbolic link refused".

## 4. iCloud eviction (`CloudHooks` impl for `vault-sync`)

- **2026-10-31** · bug fix · The iCloud Drive detection is used only as the last step of the provider label, because File Provider folders under `~/Library/CloudStorage` also report ubiquitous.
- **2026-11-19** · spec aligned to code · `ensure_downloaded` polls the status every 250 ms until Current, Downloaded or timeout.
- **2026-11-19** · spec aligned to code · The iCloud Drive detection: any path under `~/Library/Mobile Documents` is true, otherwise the `NSURL.isUbiquitousItemKey` resource value.
- **2026-12-07** · security scan 2026-12-05 finding 27 · The pin never follows a link and never downloads. Before, it touched whatever the path led to.

## 4b. Plaintext files and inherited ACLs

- **2026-12-06** · security scan 2026-12-05 findings 40 and 81 (finding 40, finding 81); owner decision 2026-12-06 · Section added: `acl::strip_acl` for plaintext exports and decrypted attachments.
- **2026-12-07** · orchestrator's choice, open to the owner · Accepted limit: a process of another account that opens the temp file between its creation and the strip keeps a readable descriptor.

## 4c. Quarantine mark for saved attachment copies

- **2026-12-11** · security review 2026-12-11 L-61; owner decision 2026-12-11 · Section added: `mark_quarantined` for the copy written by "Save decrypted copy…". An attachment that arrived by sync was until then written as an ordinary local file, so macOS showed none of the warnings it shows for a downloaded file.
- **2026-12-12** · `Unsupported` (no extended attributes) and `PermissionDenied` (a refusal by policy) are told apart.
- **2026-12-12** · owner decision 2026-12-12 · The CLI marks too: `vault attach get` marks the file it is about to publish.

## 5b. Dock visibility

- **2026-11-08** · Section added.
- **2026-11-08** · owner report · With the Dock icon off, the padlock stayed and the Dock icon returned when the bundle was opened again. `scripts/Info.plist` therefore sets `LSUIElement = true` and the app sets `.regular` itself at startup when "Show Vault in Dock" is on.
- **2026-11-30** · spec aligned to code · The reopen handler sets the accessory policy again only when the Dock icon is off and the live policy has become Regular; it no longer sets it on every reopen.

## 5c. Menu bar status item

- **2026-11-08** · Section added.
- **2026-11-24** · owner decision, option A · The menu shows "Hide Vault" (runs `hide`) while the app reports its main window shown.
- **2026-11-30** · owner report: the window opened behind another app's window · "Coming to the front": activation is requested while the click is handled, and `window::bring_key_or_main_window_to_front()` raises the window.

## 5d. Login-item launch detection

- **2026-11-10** · Section added.

## 5e. Launch at login

- **2026-12-23** · spec aligned to code · Section added. `crates/vault-macos/src/login_item.rs` (registering the app as a login item through `SMAppService.mainAppService`) had no section; 5d covers only `login_launch.rs`. The section states its API, status mapping, refusal from a bare binary, error mapping, `unsafe` use and stubs as the code has them.

## 5f. System accent colour

- **2026-12-23** · spec aligned to code · Section added. `crates/vault-macos/src/appearance.rs` (accent colour and its change notification) had no section. The section states its API, threading, `None` cases, the Multicolour behaviour and its two `unsafe` blocks as the code has them.

## 7. Packaging — `scripts/package.sh`

- **2026-11-19** · spec aligned to code · Step 1 builds with `--profile dist` (fat LTO, stripped, dSYM copied next to the bundle); step 4 notarizes and staples the app and again the signed dmg.
- **2026-11-27** · security review 2026-11-26 I-01 · Groundwork for a Touch-ID-capable Developer ID build: rendered entitlements, the embedded provisioning profile, and the equality check of the signed app's entitlements.
- **2026-11-28** · security review 2026-11-28 L-46 · The deny-list of step 3b is independent of, and runs before, the equality check; entitlements are read only with `codesign -d --entitlements - --xml`. The deny-list had gone missing from the script, and the old `:-` form is being retired.
- **2026-11-29** · security review 2026-11-28 L-45 · `package.sh` deletes the previous dist binary and dSYM and builds with an explicit `--target-dir`, so a redirected build fails at the copy instead of signing a stale binary. The spec gave no date; the sentence entered it with commit `0410e0a` of 2026-11-29.
- **2026-11-30** · security review 2026-11-28 I-22 · The Apple-ID fallback passes `--no-validate` and warns; the password is visible in the process listing for seconds, not the "milliseconds" the script claimed until then.
- **2026-12-07** · security scan 2026-12-05 finding 50 · The `VAULT_NOTARY_*` values are taken into unexported shell variables and removed from the environment before the build.

## 8. Tests

- **2026-12-07** · security scan 2026-12-05 finding 80 · The `Clipboard` tests never read or write the general pasteboard. They used to save the developer's clipboard and write it back as a new, unmarked entry that no timed clear, lock or launch check would ever remove.
- **2026-12-07** · Tests added: `pin` on a symlink and on a FIFO; the four `strip_acl` cases.
