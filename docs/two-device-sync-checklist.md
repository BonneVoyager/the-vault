# Two-device sync checklist (manual)

Up to date with the build of 2026-12-04 (backups local to each Mac, conflicted copies deleted after merge, restore wins on every Mac, a Mac locks when the master password is changed on another). Run both Macs on the SAME build.

One person, two Macs (A and B), one vault package shared through iCloud Drive (pass 1) and again through Dropbox (pass 2). Tick the box per step. Citations in parentheses point to `specs/03-sync.md` (03), `04-macos.md` (04), `05-ui.md` (05) or the app source for the exact string.

What this checklist does not repeat: `scripts/sync-lab.sh` already proves, through the CLI and a fake cloud, the merge rules of 03 §5 (different fields, same field, delete vs edit, rename vs favourite, tag vs icon, field removal, attachment blob order, conflict copies in all four shapes, v1 upgrade, concurrent writers on one package). Scenarios 2 to 7 below repeat a lab case only for what the lab cannot show: the app's edit buffer stamping only the touched attribute on Save, the real provider's delivery, and the toasts. The lab never touches real iCloud/Dropbox, eviction, Touch ID, the Settings tabs or the lock path; those are scenarios 8 to 16.

## Automated part (Dropbox pass)

`scripts/two-mac/run.sh` runs S1 to S6 and S10 on two real Macs: it runs on A, drives B over SSH, uses the CLI on both against a dedicated `vault-two-mac-test` folder in Dropbox, and prints PASS or FAIL per scenario. Setup and limits are in `scripts/two-mac/README.md`; try `run.sh --self-test` first (one Mac, no SSH, no Dropbox). It checks that the data ends up right on both Macs through the real provider. It does not show anything the app displays, so these stay manual: toasts and notices, S3's history list, S7 to S9, S11 to S16, S13b, and everything from S17 on.

## 1. Preconditions

- [ ] Both Macs: macOS 15+, same Apple ID (iCloud Drive on) and the same Dropbox account, both signed in and idle (no "syncing" badge).
- [ ] Both Macs: clocks set automatically. Wherever a step says "later", wait at least 10 s so the order is unambiguous (clock skew can flip a true conflict, 03 §5).
- [ ] Build on both: `cargo build --workspace`, then `cargo run -p vault-app` from a Terminal so stderr stays visible (README "Build and run"). The CLI is `cargo run -p vault-cli --` (README "CLI quick example").
- [ ] Pass 1 location: `~/Library/Mobile Documents/com~apple~CloudDocs/` (iCloud Drive in Finder), folder `vault-test`. Pass 2: `~/Dropbox/vault-test` or `~/Library/CloudStorage/Dropbox/vault-test`. Use a throwaway vault and master password of at least 50 bits (05 §2.1).
- [ ] Provider label: on A in the create dialog the hint badge reads "In iCloud Drive: syncs to your other devices" (pass 2: "In Dropbox: ...") (choose.rs, 05 §2.1). After opening, `Cmd+,` then Sync & Backup: the status line reads "Last saved <date> · iCloud Drive · watching for changes" (pass 2: "Dropbox") (settings.rs, 03 §1 provider label). A "Local folder" label means the path rules did not match: stop and fix the location.
- [ ] "Offline" below means Wi-Fi off on that Mac, and "online" means Wi-Fi on and wait for Finder to show no progress badge on the package. "Wait" means up to 2 min for the toast, then check Finder. In the Dropbox pass you may pause Dropbox sync from its menu instead.
- [ ] Reset to a clean synced state (both unlocked, same items) between scenarios unless a step says otherwise.

## 2. Scenarios

### S1 First sync of a new vault

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 1.1 | A | Create new vault `sync1.vault` in the test folder. Add item "Login1" (username, password, URL) and one tag. | Package shows as one item in Finder (UTI). Inside (Show Package Contents): `vault.bin` and nothing else (an `attachments/` folder appears with the first attachment); no `backups/` folder and no `.vault.bin.tmp-*` left (03 §1, §2). A `backups/` folder inside an older package is ignored by the app; delete it in Finder once. | [ ] |
| 1.2 | A | Wait for the upload badge to clear. | Settings ▸ Sync & Backup on A shows one backup row (automatic backups on: the first save of a vault with no backup yet takes one; after that at most one per hour, 03 §4). The file is in `~/Library/Application Support/dev.vault.app/backups/<vault id>/` on A only. | [ ] |
| 1.3 | B | Wait for the package to appear. `Cmd+O` > Open existing vault, pick it, unlock with the master password. | Unlocks; "Login1" listed with the same fields and tag. Footer reads "created <d> · modified <d> · <device>" with A's device name (05 §2.3). | [ ] |
| 1.4 | B | Settings > Sync & Backup. | Same provider label as A; "watching for changes" (settings.rs). | [ ] |
| 1.5 | B | Add item "Login2", wait 5 s. | A (unlocked) lists "Login2" and shows the toast "Vault updated from another device" (sync.rs, 03 §3 step 6, 05 §3). | [ ] |
| 1.6 | A, B | `shasum <pkg>/vault.bin` on both after both idle. | Identical hashes (convergence, 03 §3 step 6e, §5). | [ ] |

### S2 Concurrent edits to different fields

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 2.1 | A, B | Both unlocked, "Login1" visible. Both go offline. | n/a | [ ] |
| 2.2 | A | Edit Username to `alice`, Save (`Cmd+S`). | Saved locally. | [ ] |
| 2.3 | B | Edit URL to `https://example.org`, Save. | Saved locally. | [ ] |
| 2.4 | A, B | Both online, Wait. | Both show `alice` and the new URL (03 §5 field merge by id; sync.rs). Each shows the toast "Vault updated from another device", whether the provider delivered the other Mac's file directly or made a conflicted copy that the app merged (Dropbox after two offline edits). No toast mentions a conflict, and no conflicted copy is left in the package once both are idle. | [ ] |
| 2.5 | A, B | Compare `vault.bin` hashes when idle. | Identical (03 §5: idempotent, converges in two rounds). | [ ] |

### S3 Concurrent edit of the same field, history check

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 3.1 | A, B | Both offline. Note the current Password P0 (reveal with `Cmd+Shift+R`). | n/a | [ ] |
| 3.2 | A | Set Password to `from-A-1`, Save. | Saved. | [ ] |
| 3.3 | B | Wait 10 s. Set Password to `from-B-2`, Save. | Saved. | [ ] |
| 3.4 | A, B | Both online, Wait, reveal Password on both. | Both show `from-B-2`: greater `modified_at` wins whole (03 §5 field table). | [ ] |
| 3.5 | A, B | Open the password history disclosure on both. | `from-A-1` is in the list (the losing value is kept for password fields, 03 §5 clock skew paragraph); lines read "Password · replaced <date> (<relative>)" (detail.rs). Both devices list the same entries (union, cap 10, 03 §5). | [ ] |
| 3.6 | A | In the history list: click the eye on one entry, then hold `Option`. Click Copy on each entry in turn and paste into a text field. | The eye reveals only that entry; holding Option reveals all entries, releasing hides the ones not toggled. Each Copy pastes that entry's own value (also when two entries carry the same date). | [ ] |
| 3.7 | A | Reverse the roles once: B edits first, A edits 10 s later. | Now A's value wins on both. | [ ] |
| 3.8 | A, B | On A open the history list and reveal one entry with its eye. On B change that password again and wait for A to sync. | When the change arrives A's history gains an entry and the revealed entry is masked again; a sync that does not touch this item's history leaves a revealed entry revealed (05 §2.3, 2026-12-07). | [ ] |

### S4 Delete on A vs edit on B, both orders

What decides is which action is later by the clock, not which Mac. Keep at least 10 s between the two actions.

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 4.1 | A, B | Order 1. Both offline. A deletes "Login2". Wait 10 s. B edits "Login2" (change Username), Save. | Local only. | [ ] |
| 4.2 | A, B | Both online, Wait. | "Login2" is present on both with B's edit: the edit is later than the delete, so the live item wins (03 §5 item table; 03 §9). | [ ] |
| 4.3 | A, B | Order 2. Both offline. B edits "Login2" (Username), Save. Wait 10 s. A deletes it. | Local only. | [ ] |
| 4.4 | A, B | Both online, Wait. | "Login2" is gone on both (tombstone wins when `deleted_at >= modified_at`, 03 §5). | [ ] |
| 4.5 | A | Sidebar > Recently Deleted. | After 4.4 "Login2" is listed there and can be recovered; deleting an item does not by itself create a backup. | [ ] |

### S5 Rename on A, favourite on B

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 5.1 | A, B | Both offline. A renames "Login1" to "Login1 renamed", Save. B stars it. | Local only. | [ ] |
| 5.2 | A, B | Both online, Wait. | Both show the new title and the star: per-attribute stamps, so neither attribute is lost (03 §5 item table, 2026-10-31). | [ ] |

### S6 Tag reorder on A vs icon change on B

The UI has no reorder control; "reorder" here means remove a tag chip and re-add it so it lands last (05 §2.3 edit mode, insertion order). Give "Login1" tags `one`, `two` first.

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 6.1 | A, B | Both offline. A edit mode: remove `one` with the x, add `one` again, Save. B edit mode: header tile > pick a symbol and a colour, Save. | Local only. | [ ] |
| 6.2 | A, B | Both online, Wait. | Both show tags in order `two`, `one` and B's icon; a reorder counts as a tag change and the icon is its own stamp, so both survive (03 §5). | [ ] |

### S7 Attachment added on A, opened on B (NotDownloaded then Present)

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 7.1 | A | Add file (a 20 MB file, so the blob lags the vault) to "Login1" via "Add file...". | Attachment row with name and size; blob written in `<pkg>/attachments/<id hex>.bin` (03 §1.1, 05 §2.3). | [ ] |
| 7.2 | B | Select "Login1" as soon as the vault update toast shows, before the blob finishes downloading (Finder shows progress on the blob). | Row state reads "Not downloaded yet" (or "Missing" while the blob has not arrived at all); the item itself opens normally (03 §1.1, attachments.rs). | [ ] |
| 7.3 | B | When Finder shows the blob complete, do nothing. | The state label disappears by itself within a few seconds (Present), without re-selecting the item (03 §3 `AttachmentsChanged`). | [ ] |
| 7.3b | A, B | A: edit mode, header tile > choose an image as the icon, Save. B: watch the item. | B first shows the automatic letter tile, then the image by itself once the image file has arrived; no click needed. | [ ] |
| 7.4 | B | Preview (image or text) or "Save decrypted copy...". | Content matches the original; save shows the confirm "This writes an unencrypted copy to disk." (05 §2.3). With the save panel open, and once with its "Replace?" sheet up, press ⌘L: the panel closes at once and nothing naming the file stays on the unlock screen (04 §3b, 2026-12-07). | [ ] |
| 7.5 | A | Remove the attachment, Save. B waits. | B's row disappears (a removal tombstone survives merge, 03 §5). The blob is not deleted before 24 h (orphan grace, 03 §1.1): `attachments/` still holds it. | [ ] |

### S8 Eviction (iCloud pass only)

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 8.1 | B | Quit the app. In Finder, right-click the package > Show Package Contents, right-click `attachments/<id>.bin` (S7's blob, re-add it first if needed) > Remove Download. | The file shows the cloud icon (placeholder). | [ ] |
| 8.2 | B | Open the app, unlock, select "Login1". | Attachment row "Not downloaded yet"; the item and every other field work (03 §1.1, 04 §4). | [ ] |
| 8.3 | B | Preview the attachment. | Download starts and the content appears, or the row stays "Not downloaded yet" if it times out; no crash, no error blocking the item. Record which. | [ ] |
| 8.4 | B | Lock (`Cmd+L`). Remove Download on `vault.bin` itself. Unlock with the password. | Unlock works: the file is downloaded before it is read (03 §7, 04 §4). While waiting the unlock screen shows "Unlocking...". | [ ] |
| 8.5 | B | While unlocked, go offline, Remove Download on `vault.bin`, then have A change a field and wait for it to arrive online later. Stay offline 40 s. | After the 30 s download timeout the banner "Waiting for iCloud to download the vault..." appears; the in-memory vault stays usable (03 §7, sync_banners.rs). | [ ] |
| 8.6 | B | Go online. | The banner clears on the next successful poll or save, and A's change merges in with "Vault updated from another device" (03 §7 "retries on the next watcher event"; sync.rs). | [ ] |
| 8.7 | B | Dropbox pass: set `vault.bin` to Online only (Smart Sync), then edit on A. | No banner; B merges normally (04 §4: handled by the file provider). | [ ] |

### S9 Whole-package conflict copy (iCloud)

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 9.1 | A, B | Both unlocked, both offline. A edits Username of "Login1", B edits URL; both Save and wait 3 s (autosave is 2 s, 03 §8). | Local only. | [ ] |
| 9.2 | A, B | Both online. Look at the parent folder in Finder on both. | Either one vault with merged data (iCloud merged per file), or a sibling `sync1 2.vault` / `sync1 (<host>'s conflicted copy <date>).vault` (03 §6). Record which. | [ ] |
| 9.3 | A or B | If a sibling appeared, leave the app unlocked and Wait. | Toast "Vault updated from another device" (or none if the copy held nothing new). The sibling package is gone from the folder (03 §6 discard rule). | [ ] |
| 9.4 | A or B | Settings > Sync & Backup; Finder. | No new row for the conflicted copy, no tag other than "Unsaved edits" anywhere. Both edits are present in the item. | [ ] |
| 9.5 | the other | Wait. | Receives the merged `vault.bin`; shows "Vault updated from another device" (03 §3). No sibling remains on either Mac. | [ ] |
| 9.5b | A | Optional: in Finder duplicate the package as `sync1 copy.vault` beside the original, wait. | The copy is merged (nothing changes) and LEFT in place untouched: only provider-named conflicted copies are deleted. Delete the copy by hand afterwards. | [ ] |
| 9.6 | A, B | If no sibling appeared in 9.2, repeat 9.1 up to three times varying timing. | A sibling appearing is the goal; if it never does, record "not reproduced". | [ ] |

### S10 Per-file conflict copy (Dropbox pass only)

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 10.1 | A, B | As 9.1 with the package in Dropbox. | Local only. | [ ] |
| 10.2 | A, B | Both online. Show Package Contents. | `vault.bin` plus possibly `vault (<host>'s conflicted copy <date>).bin` (03 §6). | [ ] |
| 10.3 | A or B | Wait with the app unlocked. | Toast "Vault updated from another device"; the conflicted copy is gone from the package (03 §6). | [ ] |
| 10.4 | A or B | Settings > Sync & Backup; Finder. | No row for the copy, no `backups/` folder in the package, no hidden `.vault….merged-…` file left behind. Both edits present. | [ ] |
| 10.5 | the other | Wait. | Converges; hashes of `vault.bin` equal. | [ ] |

### S11 Password change on A while B is unlocked

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 11.1 | B | Unlocked, an item open. | n/a | [ ] |
| 11.2 | A | Settings > Security > Change…, new master password (50-bit minimum), do NOT tick "Also replace the vault key". | Success. The list and the item detail on A stay visible while the change runs. | [ ] |
| 11.3 | B | Wait. | B locks by itself within seconds. The unlock card shows in red "The master password was changed on another Mac. Enter the new password." and offers no Touch ID button (05 §2.2). | [ ] |
| 11.4 | B | Enter the OLD password. | Field shakes; the red message stays. | [ ] |
| 11.5 | B | Quit and relaunch Vault before unlocking. | The message is still there and Touch ID is still not offered. | [ ] |
| 11.6 | B | Enter the NEW password. | Unlocks; the message is gone; A's data is present; Touch ID (if enabled) works again at the next lock. | [ ] |
| 11.7 | B | Edit an item, wait. | A (still unlocked, never locked since 11.2) shows the edit and the toast "Vault updated from another device". If A does not show it within 2 min, use Settings > Security > "Copy diagnostics" on A BEFORE locking it and keep the text (owner report 2026-12-04, not reproduced in tests). | [ ] |
| 11.8 | A | Edit something, wait. | B merges it; hashes converge. | [ ] |
| 11.9 | A | Optional: Settings > Security > Re-calibrate. | B locks with the same message although the password is unchanged (the file cannot tell the two apart); the usual password unlocks. | [ ] |

### S12 Touch ID across a password change (signed build only)

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 12.1 | B | Settings > Security > enable "Unlock with Touch ID". Wait until A has received the change (A shows "Vault updated from another device"). | Enabled. | [ ] |
| 12.2 | A | Change the master password, Wait. | n/a | [ ] |
| 12.3 | B | Unlocked: wait. | B locks with the red "master password was changed" message; no Touch ID button (S11). | [ ] |
| 12.4 | B | Unlock with the new password, then lock and unlock with Touch ID. | Touch ID works: a password change keeps this Mac's Touch ID. | [ ] |
| 12.5 | A, B | Variant: enable Touch ID on B while B is OFFLINE, change the password on A, then bring B online. | After B unlocks with the new password: toast "Another device changed this vault's keys, so Touch ID must be set up again in Settings > Security." and Touch ID is off (A changed the password before it had B's Touch ID entry; touch_id.rs `SLOT_GONE`). | [ ] |

### S13 Backups (each Mac keeps its own)

Backups live on each Mac in `~/Library/Application Support/dev.vault.app/backups/<vault id>/`, not in the synced package. Each Mac lists only its own.

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 13.1 | A | Note the newest row's time in Settings > Sync & Backup. Lock, unlock, edit one field, wait 3 s. | No new row if the newest is less than an hour old (at most one automatic backup per hour; unlocking does not add one, 03 §4). | [ ] |
| 13.2 | A | Delete an item. | No new row. | [ ] |
| 13.3 | B | Edit an item; A merges it. | No new row on A from receiving B's change. | [ ] |
| 13.4 | A | "Back up now". | Toast "Backed up to <file name>" and a new row. An automatic backup will not follow within the hour. | [ ] |
| 13.5 | A | Turn "Automatic backups" off, edit, wait; then "Back up now". | No automatic row; "Back up now" still adds one. Turn it back on. | [ ] |
| 13.6 | B | Settings > Sync & Backup. | Only B's own backups. None of A's rows, and no tag other than "Unsaved edits" on any row ("Conflict copy", "Unknown file" and "Not downloaded" no longer exist). | [ ] |
| 13.7 | A | Click the trash on a row. | "Delete this backup?" appears; its Delete button is grey and does nothing for about half a second, then turns red and works. After Delete the row is gone on A; nothing changes on B. | [ ] |
| 13.8 | A | Open a row. | A read-only "Backup" window with that backup's items; Option and the eye reveal values as in the main window. | [ ] |
| 13.9 | A | Different "Keep daily backups for" on A and B. | Each Mac prunes only its own folder; the settings do not interact. Pruning itself cannot be observed in one session (unit tests cover it). | [ ] |

### S13b Restore wins on every Mac

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 13b.1 | A | "Back up now". Note the row. | n/a | [ ] |
| 13b.2 | B | Edit item X, delete item Y, add item Z. Wait for A to merge all three. | A shows them. | [ ] |
| 13b.3 | A | Restore… on the row from 13b.1. | Confirm reads "Replace the current vault with this backup? Every Mac that syncs this vault goes back to it too. Items not in the backup move to Recently Deleted. The current vault is backed up first."; then the password line. | [ ] |
| 13b.4 | A | Enter the master password the backup was saved with. | Toast "Restored from <name>. 1 item not in the backup moved to Recently Deleted." A does not lock. X has its old value, Y is back, Z is in Recently Deleted. A new backup row holds the state from just before the restore. | [ ] |
| 13b.5 | B | Wait. | "Vault updated from another device"; B ends with the same content as A (X old, Y back, Z in Recently Deleted). B's newer changes did NOT undo the restore. | [ ] |
| 13b.6 | B | Edit X again, wait. | The new edit wins on both (a change made after the restore is newer). | [ ] |

### S14 Changes arriving while locked (ChangedWhileLocked)

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 14.1 | B | Lock (`Cmd+L`) and leave the app on the unlock screen. | n/a | [ ] |
| 14.2 | A | Edit "Login1" title and add an item; wait for upload. | n/a | [ ] |
| 14.3 | B | Watch the unlock screen for 30 s. | No toast and no change (the event has no UI, sync.rs; 03 §3 step 5). | [ ] |
| 14.4 | B | Unlock with the password. | The list shows A's title and new item immediately: the on-disk version is what opens (03 §3 step 5). Note whether a toast appears. | [ ] |
| 14.5 | B | Check Settings > Sync & Backup. | Nothing lost; no "Unsaved edits" row added by this step. | [ ] |

### S15 "Unsaved" backup after a lock-time save timeout

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 15.1 | A | In Terminal hold the save lock for 60 s: `python3 -c 'import fcntl,time;f=open("<pkg>/.lock","a");fcntl.flock(f,fcntl.LOCK_EX);time.sleep(60)'` | Lock held (03 §2). | [ ] |
| 15.2 | A | Within that minute edit a field and Save or wait for autosave. | The UI may freeze up to 10 s, then the toast "Another process is writing this vault. Try again in a moment." (sync.rs `SAVE_BUSY`, 03 §2). | [ ] |
| 15.3 | A | Lock (`Cmd+L`) while the lock is still held. | Toast "Could not save before locking (<error>). Unsaved changes were kept on this Mac (Settings ▸ Sync & Backup lists it as Unsaved edits)." (state.rs `LOCK_KEPT`, 03 §8 `Snapshotted`). If instead "Could not save or back up your unsaved changes before locking." appears, record it as a fail (`Unpreserved`). | [ ] |
| 15.4 | A | After the 60 s, unlock, open Settings > Sync & Backup. | A row tagged "Unsaved edits"; its `-unsaved` file is in A's local backups folder (03 §4, settings.rs). The edit is not in the vault; "Open" on the row shows it. | [ ] |
| 15.5 | B | Settings > Sync & Backup. | Nothing new on B: the copy exists only on A and is never pruned there (03 §4). | [ ] |

### S16 Remote change while editing

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 16.1 | B | Open "Login1" in edit mode and change Username to `b-edit` without saving. | Dirty edit buffer. | [ ] |
| 16.2 | A | Change the same item's Username to `a-edit`, Save. | n/a | [ ] |
| 16.3 | B | Watch the edit form. | No discard dialog; toast "Vault updated from another device"; the Username row shows the badge "changed remotely - your edit will win on save" (editor.rs `REMOTE_BADGE`, 03 §3 dirty paragraph, 05 §3). | [ ] |
| 16.4 | B | Save. Wait. | `b-edit` on both (the later edit wins, 03 §5). | [ ] |

### S17 to S25: format, key replacement, warning strips, Repair

Before starting this block:

- [ ] Both Macs run the SAME build. Both have unlocked the test vault once with the master password. Check on each: Settings > Security > "Copy diagnostics", paste into a text editor: the line `format version: 4` must be there.
- [ ] In the steps below `PKG` means the full path of the test package on that Mac, for example `~/Library/CloudStorage/Dropbox/vault-test/sync1.vault`. In Terminal set it once per Mac: `PKG="<path to the package>"` (drag the package from Finder into Terminal to get the path).
- [ ] Make a folder OUTSIDE Dropbox and iCloud for safety copies: `mkdir -p ~/vault-test-copies`.
- [ ] Touch ID lines need a signed build (`docs/signing.md`); on an unsigned build skip them.

### S17 Format upgrade across devices

Only possible if you still have a copy of a vault last saved by a build older than 58195c6 (format 3 or lower). If you have none, skip S17.

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 17.1 | A, B | Put the old-format package in the test folder; wait until it has synced to B. Do not open it on B yet. | Package present on both. | [ ] |
| 17.2 | A | Open it and unlock with the master password. | Toast "Vault upgraded to format 4." (with " Touch ID needs to be enabled again." if Touch ID was enabled for it). | [ ] |
| 17.3 | A | Settings > Security > "Copy diagnostics", paste somewhere. | `format version: 4`. | [ ] |
| 17.4 | B | Wait for sync, then open and unlock with the master password. | Unlocks; all items present; no second "upgraded" toast other than B's own Touch ID line; diagnostics show `format version: 4`. | [ ] |
| 17.5 | B | Edit an item, wait. | A shows the edit ("Vault updated from another device"); A does NOT lock (a format upgrade is not a password change). | [ ] |

### S18 The "older file" warning is not raised by ordinary sync

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 18.1 | A, B | Both unlocked and in sync. B: Wi-Fi off. | n/a | [ ] |
| 18.2 | B | Edit item X (any field), Save. | Saved locally. | [ ] |
| 18.3 | A | Edit a different item Y, Save, wait 10 s. | Saved and uploaded. | [ ] |
| 18.4 | B | Wi-Fi on. Wait up to 2 min. | Both Macs show both edits. | [ ] |
| 18.5 | A, B | Look at the top of the main window and at the toasts on both. | NO amber strip "This vault file is older than the version last seen on this Mac." and NO toast "An older vault file arrived from another device; your newer state was kept." | [ ] |

### S19 Putting an old file back is flagged (rollback)

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 19.1 | B | Quit Vault on B for this whole scenario (so B does not interfere). | n/a | [ ] |
| 19.2 | A | Lock Vault (`Cmd+L`). In Terminal: `cp "$PKG/vault.bin" ~/vault-test-copies/before-s19.bin` | A copy of the current file exists. | [ ] |
| 19.3 | A | Unlock, add a new item "S19 item", wait 5 s, lock (`Cmd+L`). | Saved. | [ ] |
| 19.4 | A | In Terminal: `cp ~/vault-test-copies/before-s19.bin "$PKG/vault.bin"` | The old file is back in the package. | [ ] |
| 19.5 | A | Unlock with the master password. | Unlocks. "S19 item" is missing. An amber strip at the top of the main window reads "This vault file is older than the version last seen on this Mac." with two links: "Show backups" and "Keep this version". | [ ] |
| 19.6 | A | Lock and unlock; then quit Vault and open it again. | The strip is still there each time. | [ ] |
| 19.7 | A | Click "Show backups". In the list pick the newest row, "Restore…", confirm, enter the master password. | Toast "Restored from …"; "S19 item" is back; the strip is gone. | [ ] |
| 19.8 | A | Repeat 19.2 to 19.5, then click "Keep this version" instead. | The strip disappears and stays away after lock and relaunch; "S19 item" stays missing (you accepted the older file). | [ ] |
| 19.9 | B | Open Vault on B again and let it sync. | B ends with the same items as A. | [ ] |

### S20 Replace the vault key on A (B synced and LOCKED first)

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 20.1 | A, B | Both in sync. Give one item an attachment on A and wait until B shows it without "Not downloaded yet". | Attachment present on both. | [ ] |
| 20.2 | B | Lock Vault (`Cmd+L`) and leave it on the unlock screen. | Locked. | [ ] |
| 20.3 | A | Safety copy: `cp -R "$PKG" ~/vault-test-copies/before-s20.vault` | Copy exists (needed for S22). | [ ] |
| 20.4 | A | Open the item's attachment once (preview) so it is downloaded. | Opens. | [ ] |
| 20.5 | A | Settings > Security > "Change…". Enter the current password, a NEW password twice, tick "Also replace the vault key", submit. | Progress "Re-encrypting attachments… 1 of 1" (n of m), then the toast "Vault key replaced." (plus " Touch ID needs to be enabled again." if it was on). The list and item stay visible meanwhile. | [ ] |
| 20.6 | A | Settings > Security > "Copy diagnostics", paste. | `key epoch: 1` (one higher than before). | [ ] |
| 20.7 | A | Open the attachment again. | Opens. | [ ] |
| 20.8 | B | Wait 2 min for sync. Enter the OLD password. | One shake and the red line "This password opens the vault as this Mac last saw it, but not the file that is there now. The vault file may have been altered or replaced, or its password changed on another device; a backup may hold a good copy." (the old password still opens the copy B last verified, but not the new file). | [ ] |
| 20.9 | B | Enter the NEW password. | Unlocks with all items. NO amber strip: B was unlocked earlier in this same run of the app, so it recognises the new key as its own vault's (05 "re-claimed in session"). If Touch ID was enabled on B: toast "Another device changed this vault's keys, so Touch ID must be set up again in Settings > Security." | [ ] |
| 20.10 | B | Settings > Security > "Copy diagnostics", paste. | `key epoch: 1`, the same as A. | [ ] |
| 20.11 | B | Lock and unlock again with the NEW password. | Unlocks; still no amber strip. | [ ] |
| 20.12 | B | Open the item's attachment. | Opens (it may show "Not downloaded yet" for a moment first: the file has a new name after the key replacement). | [ ] |
| 20.13 | A, B | In Terminal on each: `ls "$PKG/attachments"` a few minutes later. | Only the new attachment file(s); the old file name from before 20.5 is gone on both. Note any that remain. | [ ] |

### S20b Key replacement while B is not running (cold start)

Same as S20, but B has QUIT Vault before 20.5 and opens it only afterwards. A Mac that has not unlocked the vault in the current run of the app cannot tell the new key from a foreign file, so it asks.

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 20b.1 | B | Quit Vault (`Cmd+Q`). | Not running. | [ ] |
| 20b.2 | A | Replace the vault key again as in 20.5 (new password, box ticked). Wait for the toast and for sync. | "Vault key replaced."; diagnostics `key epoch: 2`. | [ ] |
| 20b.3 | B | Open Vault, unlock with the NEW password. | Unlocks. An amber strip reads "This Mac's saved settings are for a different version of this vault. If you replaced the vault key on another device, choose Use this vault on this Mac." with links "Show backups" and "Use this vault on this Mac". | [ ] |
| 20b.4 | B | Click "Use this vault on this Mac". | A confirm: "Use this file as the vault this Mac remembers? It may be your vault after its key was replaced on another device, an older copy of it, or a different file with the same identity. Touch ID will need to be enabled again." Its "Use this file" button is grey for half a second, then red. | [ ] |
| 20b.5 | B | Click "Use this file", enter the NEW password at "Enter your master password to use this vault on this Mac." | Toast "This Mac now uses this vault."; the strip is gone and stays gone after lock and unlock. | [ ] |

### S21 Key replacement while the other Mac has unsynced work (known limit)

This shows why S20 says "B synced and locked first". The result below is the documented behaviour, not a bug (03 §1.2).

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 21.1 | A, B | Both in sync and unlocked. Items D and E exist; E has an attachment. | n/a | [ ] |
| 21.2 | B | Wi-Fi off. Delete item D. Edit item E (change the username), Save. | Local only. | [ ] |
| 21.3 | A | Replace the vault key as in 20.5 (new password, box ticked). Wait for the toast. | "Vault key replaced." | [ ] |
| 21.4 | B | Wi-Fi on. Wait. | B shows "This vault was re-keyed on another device. Enter the master password to continue." | [ ] |
| 21.5 | B | Enter the NEW password. If the amber "saved settings are for a different version" strip appears, do 20b.4 and 20b.5. | Unlocked on the new key. | [ ] |
| 21.6 | A, B | Look at D and E on both Macs after sync settles. | E has B's edit on both. D MAY have come back on both (B's delete can lose to the key replacement). Record what happened. | [ ] |
| 21.7 | A, B | Open E's attachment on both. | Record whether it opens or shows "Missing" on either Mac. | [ ] |

### S22 An old copy from before the key replacement is flagged

Needs the safety copy from 20.3.

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 22.1 | B | Quit Vault on B for this scenario. | n/a | [ ] |
| 22.2 | A | Lock. Keep the current file: `cp "$PKG/vault.bin" ~/vault-test-copies/current-s22.bin` | Copy exists. | [ ] |
| 22.3 | A | Put the old file back: `cp ~/vault-test-copies/before-s20.vault/vault.bin "$PKG/vault.bin"` | Old file in place. | [ ] |
| 22.4 | A | Unlock with the OLD password (the one from before S20). | Unlocks. An amber strip reads "This vault file is from before the newest vault key this Mac has seen for it. It may be an old copy." with "Show backups" and "Use this vault on this Mac". Attachments of items in this old file show the red "Missing" tag: that is expected, because the key replacement gave every attachment a new file and removed the old ones at once (03 §1.2), so the old file points at files that no longer exist. | [ ] |
| 22.5 | A | Do NOT click "Use this vault on this Mac". Lock. Put the current file back: `cp ~/vault-test-copies/current-s22.bin "$PKG/vault.bin"` | Current file in place. | [ ] |
| 22.6 | A | Unlock with the NEW password. | Unlocks with the current items; no amber strip; attachments open again (no "Missing" tag). | [ ] |
| 22.7 | B | Open Vault on B, let it sync. | Same items as A; no strip. | [ ] |

### S23 Password changed on A while B was already locked

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 23.1 | B | Lock Vault (`Cmd+L`) and leave it on the unlock screen. | Locked. | [ ] |
| 23.2 | A | Settings > Security > "Change…", new password, do NOT tick the box. | Success. | [ ] |
| 23.3 | B | Wait 2 min for sync. Enter the OLD password. | One shake and a red line under the field: "This password opens the vault as this Mac last saw it, but not the file that is there now. The vault file may have been altered or replaced, or its password changed on another device; a backup may hold a good copy." | [ ] |
| 23.4 | B | Enter the NEW password. | Unlocks; the red line is gone. (B was locked when the change arrived, so it does not show the "master password was changed on another Mac" notice of S11, and Touch ID, if enabled, still works.) | [ ] |

### S24 Repair a damaged package

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 24.1 | A | Quit Vault on A. | n/a | [ ] |
| 24.2 | A | Damage the lock entry on purpose: `rm -f "$PKG/.lock"; mkdir "$PKG/.lock"` | `.lock` is now a folder. | [ ] |
| 24.3 | A | Open Vault and open the package (Recents). | A red message: "This vault package has a damaged entry (“.lock”) and cannot be opened yet." with a "Repair" link. | [ ] |
| 24.4 | A | Click "Repair". | Toast "Moved 1 item(s) aside; opening the vault.", then the unlock screen. Unlock works; items intact. | [ ] |
| 24.5 | A | `ls -a "$PKG"` | A `.lock.quarantined-<number>` entry exists beside `vault.bin` (nothing was deleted). | [ ] |
| 24.6 | B | Wait for sync. Use the vault normally (edit an item). | B works normally; the edit reaches A. The quarantined entry may appear in B's package too; that is fine. | [ ] |
| 24.7 | A | Clean up: `rm -rf "$PKG"/.lock.quarantined-*` | Removed. | [ ] |

### S25 Old in-package backups folder is ignored

Only if a package still has a `backups/` folder from a build before 2026-12-01 (`ls "$PKG"` shows `backups`).

| # | Dev | Action | Expected | Pass |
|---|---|---|---|---|
| 25.1 | A | Note what is in it: `ls "$PKG/backups" | wc -l`. Use the vault for a while (edit, "Back up now", lock, unlock). | The count does not change: the app does not list, read, write or delete anything there. Settings > Sync & Backup shows none of those files. | [ ] |
| 25.2 | A | Delete it: `rm -rf "$PKG/backups"` | Gone on A; gone on B after sync; no message in the app on either Mac. | [ ] |

## 3. Pass 2 (Dropbox)

Move the vault to a fresh Dropbox folder (new vault, do not copy the iCloud one) and repeat S1 to S7, S10 (replaces S9), S11 to S16 with S13b, and step 8.7 (skip 8.1 to 8.6). Provider label must read "Dropbox" in step 1.4.

## 4. What to collect when a step fails

- Terminal stderr of the app on both Macs (`vault: ...` lines, `backup taken: <path>`); start with `RUST_LOG=debug` for more.
- Screenshot of the toast or banner and of Settings > Sync & Backup.
- The whole package, copied before touching it (`cp -R`): `vault.bin`, `attachments/`, and any sibling `* 2.vault` or `vault (... conflicted copy ...).bin` still unmerged; and each Mac's local backups folder `~/Library/Application Support/dev.vault.app/backups/<vault id>/` (backups and `-unsaved` copies).
- Settings > Security > "Copy diagnostics" on both Macs, taken before locking or quitting. Note the `ls -l@` and `shasum vault.bin` per Mac.
- Inspect each side from the COPY (the CLI saves and merges when it runs `sync`; never run it on the live package): `export VAULT_FILE=<copy>`; `cargo run -p vault-cli -- list`; `cargo run -p vault-cli -- get "<title>" --ids --reveal` (add `--password-env VAR` to skip the prompt). Diff A's and B's output; field ids show which side holds which field.
- To see what the merge would do: `cargo run -p vault-cli -- sync` on the copy (prints the events and "synced: N conflict copies absorbed"; a problem line plus "not converged" is a fail).
- The Mac names, the exact wall-clock time of each edit, and whether Wi-Fi was off, so clock-order questions can be answered.
