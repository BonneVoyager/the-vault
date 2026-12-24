# 04 — `vault-macos`: platform integration

The only crate allowed `unsafe` and macOS-only dependencies. Everything here is behind a small trait or function so `vault-app` can be built with stub impls on CI machines without a Secure Enclave.

Dependencies: `vault-core` (path), `thiserror` (`MacError`), `uuid` (device id, v4), `dirs` (Application Support path), `tracing` (device-id fallback warning), `secrecy` (`write_concealed` input), `ciborium` (Touch ID Keychain payload, §2.1d), `rqrr` (QR decoding, no `img` feature), and on macOS only `objc2`, `objc2-foundation`, `objc2-app-kit`, `objc2-local-authentication`, `objc2-security` (Keychain, Secure Enclave), `objc2-core-foundation`, `objc2-core-graphics`, `objc2-service-management`, `block2` (open-panel completion handler, §3b), `libc`, `zeroize` (QR scan buffers). Pin all with `=` (this crate overrides the CLAUDE.md caret rule).

Minimum target: macOS 15 (passkey PRF needs it; `LSMinimumSystemVersion 15.0`).

## 1. Device identity

`device_id() -> Uuid` — generated once, stored in `~/Library/Application Support/<bundle id>/device_id`. Used as `device_id` in items and in the Dropbox conflict pattern. Not secret.

**Reading the file.**
- The file is read without following a symlink, without blocking, as a regular file only and capped at 64 bytes.
- Off macOS the open follows a symlink and can block on a pipe; the regular-file check and the 64-byte cap hold everywhere.

**Creating the file.**
- A missing file is created (0600) with a new id, put in place with a no-replace link so nothing planted at the path is ever overwritten; if another process created it meanwhile, its valid id wins.
- On a volume without hard links (the link fails with EPERM, ENOTSUP, EOPNOTSUPP or ENOSYS) the new file is put in place with a no-replace rename (`renamex_np`, `RENAME_EXCL`) instead, never a replacing one, so such a home folder should not get a throwaway id at every launch.
- That rename is verified on APFS with an injected link error only; whether FAT, exFAT or SMB honour the no-replace rename is not verified, and where they do not the outcome is the temporary id described below.
- Temp files of ours left by a killed run (`device_id.tmp-*`, regular files, older than 10 minutes) are removed when the file is created.

**An unusable entry.**
- Any other entry there (a symlink, pipe, folder, device, a larger file, text that is not a UUID, a read error) is left exactly as it is, and that process uses a temporary random id instead, the same one for the whole run, with one warning naming the reason.
- Stated consequence: until the user removes the bad entry, each launch on that Mac stamps its edits with a different throwaway device id, which only feeds merge tie-breaks and conflict-copy names; nothing is lost.

**Override and API.**
- `VAULT_DEVICE_ID` overrides the file for one process.
- `device_id()` works the id out once per process and keeps it.
- `device_id_is_temporary() -> bool` says whether that id is the unpersisted fallback (a bad entry, a file that could not be created, an invalid `VAULT_DEVICE_ID`, no Application Support folder), which the app shows as one line in Settings (05 §2.5).

### 1b. Host facts

`os_version() -> String` ("15.1.1", from `NSProcessInfo.operatingSystemVersion`) and `model_identifier() -> String` ("Mac15,6", from `libc::sysctlbyname("hw.model")`, one `unsafe` call with a `// SAFETY:` comment and a fixed 256-byte buffer since rustix has no sysctl; "unknown" on any error, bad length or non-UTF-8). Patch version omitted when 0. No network, no secrets. Used by the Copy diagnostics block (05 §2.5).

## 2. Touch ID convenience unlock

Goal: after the user has unlocked with the master password once on this Mac, subsequent unlocks can use Touch ID. Security property: the vault key never leaves the process unencrypted except in memory; the wrapping key lives in the Secure Enclave and requires biometry to use.

Design (per vault, keyed by `vault_id`):

```
1. On "Enable Touch ID" (requires vault unlocked):
   a. Create a Secure Enclave key:
        SecKeyCreateRandomKey with
          kSecAttrKeyType = kSecAttrKeyTypeECSECPrimeRandom
          kSecAttrKeySizeInBits = 256
          kSecAttrTokenID = kSecAttrTokenIDSecureEnclave
          kSecAttrAccessControl = SecAccessControlCreateWithFlags(
              kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
              kSecAccessControlPrivateKeyUsage | kSecAccessControlBiometryCurrentSet)
          kSecAttrApplicationTag = "<bundle id>.enclave.<vault_id>"
   b. Generate kek = 32 random bytes.
   c. vault.add_enclave_slot(kek) → slot_id   (vault-core)
   d. Encrypt kek with the SE public key (SecKeyCreateEncryptedData, eciesEncryptionCofactorVariableIVX963SHA256AESGCM)
      → store ciphertext in Keychain generic password item:
          service = "<bundle id>.enclave", account = "<vault_id>", data = CBOR{ slot_id, ciphertext, domain_state }
          kSecAttrAccessibleWhenUnlockedThisDeviceOnly, no iCloud sync
   e. zeroize kek.
2. On unlock via Touch ID:
   a. Load Keychain item → { slot_id, ciphertext, domain_state }; a missing domain_state (older item) returns BiometryChanged, forcing a re-enroll
   b. SecKeyCreateDecryptedData with the SE private key. The OS prompts Touch ID (LAContext with reason "Unlock <vault name>", the name through `text::sanitize_line` and cut at 60 characters).
   c. vault.unlock_with_kek(slot_id, kek); zeroize kek.
3. On "Disable Touch ID" or on biometry change (BiometryCurrentSet invalidates the key → decryption errors):
   a. remove Keychain item, delete SE key, vault.remove_slot(slot_id) (requires master password).
```

Policy, enforced by `vault-app`, not here:
- **When the master password is required.** Master password required after reboot (detect via boot time), after 7 days, and after 5 failed Touch ID attempts.
  - The failure counter resets only at a password proof (the list is under "Authenticated policy entry" below); creating a vault is one.
  - If boot time cannot be read, require the password (fail closed).
  - A recorded last password unlock more than 5 minutes in the future (clock skew allowance) also requires the password: an edited policy entry or a corrected clock must not make the 7-day and reboot rules pass forever.
- **The policy entry is bound to the vault's key, not just its plaintext id.** It carries the vault's `local_state_tag` and is read, reset or removed only for a session whose unlocked vault reproduces that tag (rules in 05 §2.3 "This Mac's per-vault state"). So:
  - a different file carrying the same id cannot reset the clock or the failure count;
  - a failed Touch ID attempt never removes or invalidates an enrolment before a password unlock of the owning vault.
- **Slot cap.** Enrolment adds the slot with `try_add_enclave_slot` and reports a refusal (the 256-slot cap of 01 §1) as "Could not enable Touch ID: <error>".
- Touch ID can be enabled only after a successful master-password unlock in this session.
- **Format.** Touch ID is offered and used only while the vault file's format label is known and is the current format version (rules and texts in 05 §2.2 "Touch ID needs a known current format"): a file with any other label has the card of 05 §2.2 and no Touch ID.
- **Key rotation.** `rotate_vault_key` drops the enclave slot; Touch ID must be re-enrolled afterwards.
- **Biometry change** is detected by comparing the stored `LAContext.domainState.biometry.stateHash` (macOS 15 API; byte-identical to the deprecated `evaluatedPolicyDomainState`, so enrolments stored from that API stay valid; a nil hash counts as changed).
  - On mismatch the enrolment is stale and the user re-enrols.
  - The stored value is only ever compared for equality, so a future API change costs one re-enrol, never a lockout.
- **A temporarily unavailable sensor** (LAError `BiometryNotAvailable`, e.g. lid closed on an external display) maps to `MacError::NotAvailable`: the enrolment stays valid, the attempt does not count toward the 5-failure limit, and the app asks for the master password this once.
- `BiometryChanged` is reserved for states where the enrolment itself is unusable: `BiometryNotEnrolled`, a domain-state mismatch or missing stored domain state, and a missing or invalid enclave key (`errSecItemNotFound`, `errSecInvalidKeyRef`).

**Authenticated policy entry.** The policy state in settings.json (`last_password_unlock_at`, the failed-attempt counter, the boot time it was written under, the `password_changed` mark) is sealed with a MAC under the vault's key, so that an edit of the file does not pass.

Sealing:
- The entry is sealed at every password PROOF, not only at a password unlock: password unlock, creation, the unlock-screen restore that opens the file, enabling Touch ID, a successful Change Password or Re-calibrate, and the re-entered password after a re-key. Each restarts the 7-day clock.
- A foreign session never seals.
- At each seal the app writes the entry together with (a) the ids of the header's `password` slots, sorted, and SHA-256 of the KDF salt, as they are in the header just opened, and (b) `mac = local_state_mac(msg)` (01 §3).
- `msg` is the canonical CBOR encoding of the 10-element array `["vault/touch-policy/v2", vault_id, key_epoch, last_password_unlock_at, failed_attempts, boot_time or null, password_changed, [sorted password slot ids], sha256(kdf salt), enclave slot id (16 bytes) or null]`.
- The message is the ciborium encoding of that array (definite lengths, shortest integers, ids as 16-byte strings sorted bytewise; the label is the array's first element, which is what 01 §3 means by "starts with"). Two vectors are pinned in the tests.
- `sha256(kdf salt)` is over the header's 32-byte salt.
- The sealed `password_changed` (a bool) is always false: the requirement itself is the `password_changed` mark of 05 §2.2, and a deleted mark is caught by the slot comparison.
- The sealed `boot_time` is covered by the MAC but not compared: the reboot rule compares the sealed `last_password_unlock_at` with the current boot time, which is the stronger test.
- The last element is the subject of "The seal covers this Mac's enclave slot id" below.

Before an unlock:
- The entry is read as a hint (the key is not available): a missing entry, a missing or malformed MAC, or a hint that already fails the policy means the password is required and Touch ID is not offered.
- An entry without a MAC, slot ids or salt hash (written by an older build) reads as not enrolled until the next password unlock seals it: after updating, one password unlock and no new text.

Right after EVERY Touch ID unlock, with the vault key now in memory:
- The app (1) verifies the MAC over the stored entry and (2) compares the stored password slot ids and salt hash with the header just opened.
- If the MAC fails, or the ids or the salt hash differ, the app locks at once, sets the password requirement of 05 §2.2 and shows its notice; nothing the session read is shown first.
- The ids or the salt hash differ when the master password or its KDF settings were changed, on this Mac or another, since the last password unlock here. This also covers a Mac that was locked, closed or quitting when the change arrived, which gets no `PasswordChangedElsewhere` event.

Failed attempts:
- The failure counter is split: the sealed `failed_attempts` is the baseline at sealing (always 0), and the running count of failed Touch ID attempts is kept beside the entry, outside the MAC (no key is available when an attempt fails).
- The policy uses their sum, so editing the running count down gains attempts only inside the sealed 7-day and boot window.
- A replay of an older, validly MACed entry can at most reset that counter and can never extend the 7-day window, because `last_password_unlock_at` is inside the MAC and is checked against the clock and the boot time.

Stated limit: an attacker who can both write settings.json and present the enrolled finger gains nothing new; one who can only write the file cannot keep Touch ID alive past the policy or hide a password change.

Known mismatch in wording, accepted: after a restore that replaced the file (`Replaced`) with a backup whose password slots differ, the first Touch ID unlock is refused once with the "changed on another Mac" notice.

**The seal covers only the header the proof covered.** A password proof vouches for the header it was checked against, and several operations merge before they seal: a password unlock absorbs conflicted copies, and a save merges the file on disk first. If such a merge adopts another Mac's password change, sealing the adopted header would leave only the unauthenticated `password_changed` mark in settings.json asking for the new password, and deleting that mark would let Touch ID open the vault.

Therefore every sealing path subscribes to the sync events before its operation and seals only when the operation raised no `PasswordChangedElsewhere` and, where the proven header is known, the header afterwards has the same password slot ids and salt:
- a password unlock and the restore from the unlock screen (against the slot ids of the file as it was before the unlock; a change of the salt alone that a merge adopts raises the event too);
- a deferred password change completed by a later save (the seal waits with the header the change made and is dropped if the save ends on another);
- Change Password, Re-calibrate, "Use this vault on this Mac" and Disable (by the event);
- enabling Touch ID (the entry is then sealed for the header the session proved);
- the password re-entered after a re-key.

A withheld seal leaves the stored entry as it was, which then does not match the header, so the next Touch ID unlock is refused and the next password unlock seals again; nothing new is shown. The lock's save and the Touch ID unlock have this guard too.

**Who may remove Keychain material.** This Mac removes a vault id's Keychain item and enclave key only for a session holding its own Touch ID entry for that id (stale cleanup, its own key replacement), or on Disable or "Use this vault on this Mac"; with no entry or another file's entry, never. A look-alike file with the same vault id therefore cannot remove the real item when settings.json has no entry for that id.

A Disable that a vault switch overtakes still removes the policy entry it disabled, once its task has succeeded (the password checked, the Keychain item's removal tried, and this Mac's slot removed from the header and saved where the seal covered it): only an entry that still carries the tag and slot captured when the task began, and only when the closed session shows that key or a later key of the same session proven with the password. A failed Keychain removal is only logged; a refused password or a failed save leaves the entry in place.

**The seal covers this Mac's enclave slot id.** The entry in settings.json names the enclave slot this Mac enrolled, and Disable and the stale clean-up remove an enclave slot from the header. If they removed whatever enclave slot of that id the header held, someone who could edit settings.json here, without the key or the finger, could point the entry at another Mac's slot and have this Mac remove it from the synced vault. Therefore:
- The last element of the sealed message (the 10-element array under "Authenticated policy entry") is this Mac's enclave slot id (16 bytes) or null.
- The entry also stores `seal_version` (2) and `slot_sealed`, which are not in the MAC (a wrong value only makes it fail).
- Version 1 of the seal (a 9-element message labelled `vault/touch-policy/v1`, with the same encoding rules and without the slot id) is not verified: an entry sealed under it, like one without a MAC, reads as not enrolled until the next password proof seals it under version 2, with a null slot unless the stored version 2 seal already covered one; one password unlock after updating and no new text.
- Enabling Touch ID seals the new slot id with the entry.
- A header enclave slot is removed by Disable or the stale clean-up only when the stored version 2 MAC verifies under the open vault's key and covers that id.
- Otherwise only this Mac's Keychain item, enclave key and settings entry go (as "Who may remove Keychain material" allows), and this Mac's own slot stays in the header as an orphan nothing can open until a key replacement drops it (only in the migration window or under tampering).
- A settings-only writer can therefore not remove another Mac's slot.

**Adoption at a Touch ID unlock.** One seal is written without a password proof: after a Touch ID unlock that passed every policy check under an authentic version 2 entry, the app re-seals that entry with the slot id whose key just opened the vault (the id returned by the unlock, never the one in settings.json) when the seal did not cover it yet.
- Every other sealed field is copied unchanged from the verified entry, so the 7-day clock, the failure baseline and the password-slot comparison are not moved.
- A slot of another Mac cannot be opened by this Mac's enclave key and is never adopted.
- Without adoption, Disable on a Mac enrolled by a build whose seal did not cover the slot id would leave its slot in the header until Touch ID was turned off and on again.

**Stated limit.** The KEK is zeroized in this crate's own buffers, but the `CFData` copies the Security framework hands back and takes in (the plaintext of `SecKeyCreateDecryptedData`, the input of `SecKeyCreateEncryptedData`) are released without being wiped: Core Foundation owns that memory and offers no wipe. Same class as the stated limits for the HKDF and HMAC states in 01 §3.

API:

```rust
pub struct Biometric;
impl Biometric {
    pub fn available() -> bool;
    pub fn enroll(vault_id: Uuid, kek: &SecretVec<u8>, slot_id: Uuid) -> Result<(), MacError>;
    pub fn unlock(vault_id: Uuid, reason: &str) -> Result<(Uuid, SecretVec<u8>), MacError>;  // (slot_id, kek)
    pub fn is_enrolled(vault_id: Uuid) -> bool;
    pub fn unenroll(vault_id: Uuid) -> Result<(), MacError>;
}
pub enum MacError { NotAvailable, UserCancelled, BiometryChanged, Keychain(i32), Other(String) }
```

### 2b. Passkey unlock (post-phase-5, macOS 15)

Uses `ASAuthorizationPlatformPublicKeyCredentialProvider` with the PRF extension.

- **Enrol:** register a passkey for `rp_id` with `prf_salt` → `(credential_id, prf_output)`; derive the KEK per `01` §2 and `vault.add_passkey_slot(...)`.
- **Unlock:** assertion with `prf_salt` → `prf_output` → KEK → `unlock_with_kek`.
- The passkey syncs through iCloud Keychain, so a second Mac needs no extra enrolment.
- **Constraints:**
  - a native app may only use an `rp_id` it is associated with, which means an Associated Domains entitlement and an `apple-app-site-association` file hosted on that domain (owner to choose the domain);
  - the PRF output must be verified identical across devices before cross-device unlock is advertised.
- **API:** `Passkey::register(vault_id, prf_salt) -> Result<(Vec<u8>, SecretVec<u8>), MacError>`, `Passkey::assert(credential_id, prf_salt, reason) -> Result<SecretVec<u8>, MacError>`, `Passkey::available() -> bool`.

## 3. Pasteboard

```rust
pub struct Clipboard;
impl Clipboard {
    /// Prepares the pasteboard with NSPasteboardContentsOptions.currentHostOnly (never reaches Universal Clipboard),
    /// then writes org.nspasteboard.ConcealedType BEFORE public.utf8-plain-text so no poller sees the text unmarked.
    /// On any write failure the pasteboard is cleared and None is returned.
    pub fn write_concealed(text: &SecretString) -> Option<ChangeCount>;
    /// Clears only if the pasteboard changeCount is still ours.
    pub fn clear_if_unchanged(cc: ChangeCount);
}
```

`vault-app` schedules `clear_if_unchanged` after the configured delay (default 30 s). Also clear on lock.

**Leftover after a crash.** A change count of our entry that lives only in process memory would leave the copied secret on the pasteboard after a crash, a kill or a power loss inside the window. Therefore:
- Each successful secret copy writes `~/Library/Application Support/<bundle id>/clipboard.json` = `{"change_count": i64, "boot_time": unix secs}` (0600, written like `settings.json`, 05 §1; never the text, its length, the item or the field).
- The timed clear, lock, quit and noticing that another app wrote since remove it.
- At launch, before settings load and the first window and without a vault, the app clears the pasteboard only if all of these hold:
  - the record is a regular file of at most 1 KiB with exactly those two keys;
  - its boot time equals the current one to the second (an unreadable boot time never matches and writes no record);
  - the pasteboard's change count still equals the recorded one;
  - the entry carries the concealed type (`Clipboard::has_concealed_type`).
- The record is removed in every case.
- A failed record write never fails the copy.

Stated limits:
- a crash between the pasteboard write and the record write leaves the entry unmarked;
- a stepped wall clock moves the reported boot time, so the record is then skipped and the entry stays;
- the change counter restarts with a new login session or pasteboard-server restart in the same boot, so another app's concealed entry that lands on exactly the recorded count, or a first instance's live copy when a second Vault instance launches, can be cleared early (it errs toward clearing a concealed entry, never toward keeping ours);
- the record write (two fsyncs and a rename) runs on the main thread after each copy.

**Copies from inputs.** Every copy of a secret in the app goes through the path above, including the input's own ⌘C/⌘X:
- In a revealed password, PIN or one-time-code editor input, Copy and Cut copy the selection (or the whole value when nothing is selected) through the concealed, this-Mac-only, auto-clearing path.
- Cut needs a selection and then deletes it (with nothing selected it does nothing, like the toolkit).
- Unknown-kind inputs get no reveal toggle, stay masked, and ⌘C copies nothing.
- Every revealable master-password input (create, change, the Touch ID, re-calibrate and rotate-key prompts, backup viewer, Settings restore, sync banners) refuses Copy and Cut outright.
- Notes are plain by 05 §2.3.
- The generator preview is cleared on lock.

### 3b. Screen capture (best effort)

`window::exclude_app_windows_from_capture() -> usize` sets `NSWindow.sharingType = .none` on every app window; `vault-app` calls it on the main thread whenever a window is created. Apple documents this constant as legacy and says it must not be relied on to hide content, so it is set as best effort only and never described to the user as protection.

**Window minimum size.** `window::set_min_content_size_for_view(ns_view: NonNull<c_void>, width: f64, height: f64) -> bool` (unsafe; the view pointer comes from gpui's raw window handle) and `window::set_key_window_min_content_size(width: f64, height: f64) -> bool` set `contentMinSize` on that one window when it is titled, not an `NSPanel` and not a sheet; false off the main thread, off macOS, or when the filter fails.
- Never applied to every window, so item-detail windows keep their own minimum.
- AppKit grows a window that is smaller than the new minimum.
- `vault-app` sets the minimum on every sidebar toggle (820 expanded, 600 collapsed) because gpui sets a window minimum only at creation.

**Open panel.** `panel::choose_file_async(extensions: &[&str], prompt: &str, done: impl FnOnce(Option<PathBuf>) + 'static) -> bool` opens an `NSOpenPanel` in its own window through `beginWithCompletionHandler` (block2) for one file (no directories, aliases resolved, `prompt` as the button title) limited to the lowercased, deduplicated `extensions` via the deprecated but still honoured `allowedFileTypes`, because gpui's path prompt has no type filter.
- It never runs a modal loop: gpui-pre runs every foreground task from a main-dispatch-queue callback, and a `runModal` inside one starves every other main-queue callback (the auto-lock tick, the clipboard-clear timer, redraws) until the panel closes (`tests/modal_queue.rs` keeps the evidence).
- `done` is called once, on the main thread, with the path or None on cancel, after the per-thread panel slot is freed.
- The call returns false and never calls `done` off the main thread, off macOS, for an empty extension list, or while a panel is already up (one panel at a time, shared by the icon picker and the QR scan).
- `panel::cancel_open_panel()` dismisses the running panel, if any, delivering None synchronously; the app calls it from `lock`, and its callback only schedules work, never updates state inline, so the synchronous delivery inside `lock` is safe.
- The app uses the open panel for the icon picker and the QR scan (png, jpg, jpeg) and still verifies the file by magic bytes and refuses symlinks on both paths.

**Save panel.** `panel::choose_save_path_async(suggested_name: &str, start_dir: Option<&Path>, prompt: &str, done: impl FnOnce(Option<PathBuf>) + 'static) -> bool` opens an `NSSavePanel` the same way: its own window through `beginWithCompletionHandler`, never a modal loop.
- The name field is pre-filled, the start folder is used when given, `prompt` is the button title, and folders can be created.
- One panel at a time, sharing the open panel's slot (false, and `done` never called, off the main thread, off macOS or while an open or save panel of ours is up).
- `done` runs once on the main thread after the slot is freed.
- "Save decrypted copy…" uses this panel and not gpui's save prompt: a lock cannot close gpui's prompt, so the attachment's decrypted file name would stay on screen in it.

**Cancelling a panel.** `panel::cancel_panel()` (`cancel_open_panel()` is the same call under its older name) dismisses whichever panel is up:
- It empties the save panel's name field and sends AppKit's cancel.
- If the slot is still taken afterwards (AppKit can ignore a cancel while its own "replace the existing file?" confirmation is attached, and that confirmation quotes the file name) it ends an attached sheet with Cancel, hides child windows and the panel, frees the slot and calls `done(None)` itself.
- A completion call that AppKit makes later finds nothing pending, so it can neither deliver a path nor free a newer panel's slot.

**Caller duties** for the save panel:
- Pass a leaf name without control, NUL, bidi or other format characters, at most 255 bytes, never empty (the panel turns `/` into `:` and shows the rest as given, so a direction override could disguise the extension).
- `done` may run inside `cancel_panel()` and must only schedule work.
- The returned path is AppKit's, not canonicalised, and may name an existing file the user confirmed replacing in AppKit's own sheet, so the app writes through its plaintext writer with the folder-identity rule (05 §2.5) and drops a path that arrives after a lock or a vault switch.
- A path AppKit cannot express reads as a cancel.

Stated limits of the save panel:
- The forced dismissal has no automated test (the confirmation needs a real click). It passed the owner's eye check: a lock with the "Replace?" sheet up removes panel and sheet, leaves the file alone and frees the slot.
- The forced dismissal removes the confirmation only when AppKit presents it as a sheet or child window of the panel.
- The Save path has no automated test.

### 3c. QR scan from an image file

`qr::scan_qr_from_image_file(path)`:
- It reads the file through the capped reader (non-blocking open, regular file only after `fstat`, no final symlink followed: a symlink is the error "could not read image: symbolic link refused").
- It then accepts only content whose first bytes are the PNG signature (`89 50 4E 47 0D 0A 1A 0A`) or the JPEG SOI marker (`FF D8 FF`); anything else returns `Ok(vec![])` (no code found) without reaching ImageIO, so the system decoder never sniffs the other formats it supports inside the unlocked process (the app filters its open panel to PNG and JPEG and checks the same bytes).
- A file with a valid signature that ImageIO cannot decode is still a read error.
- The rqrr decode runs under `no_code_on_panic` (`catch_unwind`): a decoder panic on a malformed render is reported as no code found instead of aborting the process.
- Scan buffers are zeroized.

**Limits (L-35, still open).**
- Images over 24,000,000 pixels or 8192 px per side are refused (`MAX_IMAGE_SIDE`; the app also refuses them from the header before calling in, with "Could not read the image"); the limit is checked on the header and again on the bitmap actually decoded.
- The rqrr decode is NOT time-bounded: crafted images within the limits keep it busy for minutes or longer. Measured on an M1 Pro, release build: a grid of 1,600 fake finder patterns at 567 px, 15 s; thin vertical stripes at 2048 px, 55 s, growing with the cube of the side.
- All of that time is inside the one call `PreparedImage::detect_grids`, which exposes no stage to check a deadline at, so downscaling, a candidate cap or a deadline between stages cannot bound it.
- Callers run it off the UI thread with their own deadline: the app gives up after 10 s and refuses new scans with "Still finishing the previous scan." until the abandoned decode returns (never a second thread), so one hostile image costs one core and the scan feature until it finishes or the app quits.
- A hard limit needs a work budget inside rqrr (a fork) or a killable helper process (owner decision pending).
- The two reproductions are ignored tests: `hostile_finder_pattern_grid_is_time_bounded`, `hostile_stripes_are_time_bounded`.

## 4. iCloud eviction (`CloudHooks` impl for `vault-sync`)

```rust
pub struct ICloudHooks;
impl CloudHooks for ICloudHooks {
    fn is_evicted(&self, path) -> bool
        // NSURL.resourceValuesForKeys([NSURLUbiquitousItemDownloadingStatusKey])
        // evicted ⇔ status == NSURLUbiquitousItemDownloadingStatusNotDownloaded
        // non-ubiquitous paths → false
    fn ensure_downloaded(&self, path, timeout)
        // NSFileManager.startDownloadingUbiquitousItemAtURL, then poll status every 250 ms until Current, Downloaded or timeout
    fn pin(&self, path)
        // no public API to pin; best-effort: touch the file's atime hourly while the app runs
}
```

**The pin.** The pin never follows a link and never downloads: each tick opens the path without following a final symlink and without blocking, goes on only for a regular file after `fstat`, and sets the access time through that descriptor, leaving the modification time alone; anything else is skipped silently.
- The pin thread turns off materialisation of evicted files for itself (thread-scoped I/O policy, set every tick) and skips the tick when that cannot be set.
- Stated limits:
  - only the last path component is no-follow (a symlinked parent folder or a hard link can still redirect the touch to another file the user can open);
  - the behaviour on a really evicted iCloud file is not verified on hardware;
  - the non-macOS stub checks by path (`symlink_metadata`, regular file only) and keeps a small check-to-open race.

**Detecting "is this path inside iCloud Drive".** Any path under `~/Library/Mobile Documents` is true (covers files that do not exist yet), otherwise the `NSURL.isUbiquitousItemKey` resource value.
- The check is used only as the last step of the provider label in 03 §1 (which also drives the cloud-folder line of the CSV export confirm, 05 §2.5), because File Provider folders under `~/Library/CloudStorage` also report ubiquitous.
- Dropbox needs nothing special (it keeps a real file on disk; smart sync placeholders are handled by the file provider transparently on 15+).

### 4b. Plaintext files and inherited ACLs

`acl::strip_acl(file: &std::fs::File) -> std::io::Result<()>` removes every ACL entry from an open file, so a plaintext export or a decrypted attachment created in a folder whose ACL has inheritable entries is not readable by other accounts despite mode 0600.

- Through the descriptor only; mode bits unchanged.
- A file without an ACL is a no-op.
- A filesystem that reports no ACL support when the ACL is READ returns Ok (FAT and exFAT report "no ACL" there).
- Once entries were found, every failure to clear them, "not supported" included, is an error, and the result is re-read so entries that remain are an error too.
- Nothing off macOS.
- macOS applies inheritance when a file is created, not when it is renamed (pinned by `rename_does_not_reapply_inheritance`, APFS; not checked on SMB or NFS), so callers strip the temp file and then rename it into place.
- Caller contract: call it right after creating the file and BEFORE writing any plaintext, and treat an error as "do not write".
- Accepted limit (open to the owner): a process of another account that opens the temp file between its creation and the strip keeps a readable descriptor; closing that window would need a private 0700 temp folder stripped before the file is created in it.
- The five `acl_*` calls are declared by hand from `<sys/acl.h>` (libc does not bind them on macOS); no new dependency.

### 4c. Quarantine mark for saved attachment copies

`mark_quarantined(path: &Path) -> std::io::Result<()>` marks a regular file (a symlink or any other entry is refused, never followed) as an "other download" by Vault through `NSURLQuarantinePropertiesKey`, the public API.

- **Why.** Without the mark, an attachment that arrived by sync is written as an ordinary local file, and macOS shows none of the warnings it shows for a downloaded file.
- **The app** calls it for the copy written by "Save decrypted copy…", on its temp file before the rename, which the mark survives.
- **What macOS records.** macOS writes `com.apple.quarantine` on the file and one row (event id, time, agent "Vault", bundle id, type; no file name or path) in the user's QuarantineEvents database, which the app never clears and which outlasts the file.
- **Errors.** A filesystem that keeps no extended attributes gives `Unsupported` and a refusal by policy `PermissionDenied`; the caller saves anyway in both cases (05 §2.3) and logs the second.
- **By path.** The check and the mark are by path, so a same-user swap in between can only mark another of the user's files.
- **The CLI** marks too:
  - `vault attach get` marks the file it is about to publish, after the last byte and the fsync and before the name appears (on a volume without hard links, the new file right after its exclusive create, while it is still empty; the mark belongs to the inode and stays as the bytes are written);
  - `Unsupported` is silent, any other error prints `warning: could not mark <file name> as downloaded: <error kind>` and the download still succeeds;
  - `vault export` is not marked;
  - debug builds of the CLI skip the mark when `VAULT_CLI_SKIP_QUARANTINE_MARK` is set, which its tests and the CLI script suite use; release builds ignore the variable.
- **Not yet verified:** that macOS then warns on opening a marked `.command`, `.terminal` or `.app` (an eye check; the flags are chosen by LaunchServices, not by this code).
- **Tests.** The tests that call the real API are opt-in, so an ordinary test run adds no rows to that database.

## 5. Idle and lock triggers

```rust
pub fn seconds_since_user_input() -> f64;          // CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateHIDSystemState, kCGAnyInputEventType)
pub fn on_screen_locked(cb: impl Fn() + Send + 'static) -> Subscription;   // NSDistributedNotificationCenter "com.apple.screenIsLocked", DeliverImmediately
pub fn on_will_sleep(cb: impl Fn() + Send + 'static) -> Subscription;      // NSWorkspace.willSleepNotification
pub fn on_user_switched(cb: impl Fn() + Send + 'static) -> Subscription;   // NSWorkspace.sessionDidResignActiveNotification (fast user switch)
pub fn boot_time() -> SystemTime;                                            // sysctl kern.boottime
```

`Subscription` is a `#[must_use]` guard that removes the observer on drop; drop it on the main thread. Callbacks run on the main thread.

### 5b. Dock visibility

```rust
pub fn set_dock_icon_visible(visible: bool) -> bool;   // NSApp.setActivationPolicy(.regular | .accessory); returns the AppKit result
pub fn dock_icon_visible() -> bool;                     // NSApp.activationPolicy() == .regular
```

Main thread only. Switching to `.accessory` hides the Dock icon and the menu bar; switching back to `.regular` restores both. After switching to `.regular` the caller re-activates the app so the menu bar is drawn. Non-macOS stubs return `false`.

Launch Services puts the Dock icon back whenever a bundle without `LSUIElement` is opened again from Finder or Spotlight while running (the padlock stays, the Dock icon returns). Therefore:
- `scripts/Info.plist` sets `LSUIElement = true` and the app sets `.regular` itself at startup when "Show Vault in Dock" is on (so the Dock icon still appears for the default).
- The app also goes through gpui `App::set_activation_policy` (not AppKit directly) so gpui's own cached policy agrees and is never re-applied as Regular.
- As a belt-and-braces step, the reopen handler sets the accessory policy again only when the Dock icon is off and the live policy (`dock_icon_visible()`) has become Regular. It does not set it on every reopen, because setting the policy just before activating is a suspected cause of the window opening behind other apps.

### 5c. Menu bar status item

Shown only while Settings ▸ General "Show Vault in Dock" is off (05 §2.5), so the app is never running with neither a Dock icon nor a menu bar icon.

```rust
pub struct StatusItemCallbacks { pub open: Box<dyn Fn()>, pub hide: Box<dyn Fn()>, pub lock_or_unlock: Box<dyn Fn()>, pub quit: Box<dyn Fn()> }
pub struct StatusItem;                                     // NSStatusBar.systemStatusBar item, square length; removed on drop
impl StatusItem {
    pub fn install(locked: bool, window_shown: bool, cb: StatusItemCallbacks) -> Result<StatusItem, MacError>;
    pub fn set_locked(&self, locked: bool);                // swaps the glyph and the menu title
    pub fn set_window_shown(&self, shown: bool);           // "Hide Vault" (runs `hide`) / "Open Vault" (runs `open`)
}
```

Main thread only; callbacks run on the main thread.

- **Button image:** a template (monochrome, follows the menu bar colour) padlock glyph, closed when locked and open when unlocked, 18 pt, SF Symbols `lock.fill` / `lock.open.fill` via `NSImage::imageWithSystemSymbolName`, with a padlock drawn in code (18 × 18, template) as the fallback when the symbol is unavailable; the accessibility description "Vault, locked" / "Vault, unlocked" is set on the image.
- **Left click** runs `open`.
- **Right click or Control-click** pops a native `NSMenu`:
  - "Open Vault" (runs `open`) or, while the app reports its main window shown (`window_shown` at install, then `set_window_shown`), "Hide Vault" (runs `hide`);
  - then "Lock" (unlocked) or "Unlock…" (locked);
  - a separator;
  - "Quit Vault".
- The menu is attached only for the duration of the click so the left click keeps its action (always `open`).
- **Non-macOS stubs:** `install` returns `Err(MacError::NotAvailable)`, `set_locked` and `set_window_shown` are no-ops.

**Coming to the front.** macOS 14 and later use cooperative activation: `activateIgnoringOtherApps:` is deprecated and its flag has no effect, and `NSApp.activate()` is a request that may be refused or arrive late; `makeKeyAndOrderFront` on an app that is not active orders the window in front of the app's own windows only. Therefore:
- A left click on the status item, its "Open Vault" item, or its "Unlock…" item (only while locked) requests activation with `NSApp.activate()` synchronously while the click is handled; "Hide Vault", "Lock", "Quit Vault" and the click that only pops the menu do not.
- Opening the main window from the status item or the Dock then calls `window::bring_key_or_main_window_to_front() -> bool` (main thread only; false off the main thread, on other platforms, or with no eligible window).
- That function picks the key window if it is visible, not miniaturised, titled, not a panel and not a sheet, otherwise the frontmost such window. It requests activation again and raises the window with `orderFrontRegardless`, then `makeKeyWindow` unless the window has a sheet attached (the sheet stays key) or cannot become key, so it appears above other apps' windows even before activation lands.
- Neither step changes the activation policy, hidden, closed or minimised windows, or any window property (`sharingType` included).
- The app calls the function from a task queued after gpui's own window activation, so the main window is the one picked (05 §2.5 is unchanged).
- Whether macOS grants activation for a real click cannot be tested; it is an eye check.

### 5d. Login-item launch detection

`vault_macos::launched_as_login_item() -> bool`.

- True when the current Apple Event is the `kAEOpenApplication` event whose `keyAEPropData` parameter is `keyAELaunchedAsLogInItem`, which `loginwindow` sets when it starts a login item registered through `SMAppService.mainAppService` (the documented check, also valid for the legacy login-items list).
- Safe objc2 over `NSAppleEventManager.sharedAppleEventManager().currentAppleEvent`, main thread only (`MainThreadMarker`; off-main → false), no `unsafe` beyond what the bindings need.
- The value is only meaningful while `applicationDidFinishLaunching` is on the stack, which is where gpui runs the `app.run` closure, so the app reads it once there, before any window code, and does not keep it (nothing after startup needs it).
- False on non-macOS, when there is no current event, when the event has no such parameter (Finder, Spotlight, `open`, a `cargo run` binary), and on any error.
- Not spec'd as a stable guarantee of macOS: if it ever returns false on a real login launch, the fallback is the ordinary startup with a window (05 §2.5).

### 5e. Launch at login

Registers the app as a login item for Settings ▸ General (05 §2.5), through `SMAppService.mainAppService` (ServiceManagement, `objc2-service-management`).

```rust
pub enum LoginItemStatus { Enabled, Disabled, RequiresApproval, NotFound, Unavailable }
pub fn login_item_status() -> LoginItemStatus;                    // SMAppService.mainAppService.status
pub fn set_launch_at_login(enabled: bool) -> Result<(), MacError>; // registerAndReturnError / unregisterAndReturnError
pub fn open_login_items_settings();                               // SMAppService.openSystemSettingsLoginItems
pub fn running_from_app_bundle() -> bool;                         // NSBundle.mainBundle.bundleURL ends in `.app` (ASCII case-insensitive)
```

- **Status:** `NotRegistered` maps to `Disabled`; `Enabled`, `RequiresApproval` and `NotFound` map to the variants of the same name; any other value maps to `Unavailable`. `RequiresApproval` means registered but not yet allowed by the user in System Settings ▸ Login Items, which `open_login_items_settings` opens.
- **Bare binary:** registration works only from a real `.app` bundle, so `set_launch_at_login` returns `Err(MacError::NotAvailable)` before calling ServiceManagement when `running_from_app_bundle()` is false (`cargo run`, `cargo test`).
- **Errors:** a ServiceManagement error becomes `MacError::Other` holding the error's `localizedDescription`.
- **`unsafe`:** each ServiceManagement call is an `unsafe` binding call with its own `// SAFETY:` comment; nothing else is `unsafe`.
- **Non-macOS stubs:** `login_item_status` returns `Unavailable`, `set_launch_at_login` returns `Err(MacError::NotAvailable)`, `open_login_items_settings` does nothing, `running_from_app_bundle` returns `false`.

### 5f. System accent colour

```rust
pub struct Rgba { pub r: f32, pub g: f32, pub b: f32, pub a: f32 }   // sRGB, each 0.0..=1.0; Debug, Clone, Copy, PartialEq
pub fn system_accent_color() -> Option<Rgba>;                          // NSColor.controlAccentColor in NSColorSpace.sRGBColorSpace, getRed:green:blue:alpha:
pub fn on_system_colors_changed(cb: impl Fn() + Send + 'static) -> Subscription;   // NSSystemColorsDidChangeNotification on the default NSNotificationCenter
```

- `system_accent_color` is main thread only (`MainThreadMarker`). It returns `None` off the main thread, when the conversion to sRGB fails, and on non-macOS. Each component is clamped to `0.0..=1.0`.
- With "Multicolour" chosen in System Settings ▸ Appearance, AppKit reports the default blue, so the function returns blue.
- `on_system_colors_changed` calls `cb` on the main thread when the accent or highlight colour changes; the callback reads the new value with `system_accent_color`. The `Subscription` (§5) keeps the observer until it is dropped, on the main thread. No-op on non-macOS.
- **`unsafe`:** two blocks, each with a `// SAFETY:` comment: the `getRed:green:blue:alpha:` call (four distinct writable locals, colour already in sRGB) and the read of the AppKit notification-name constant.

## 6. Security-scoped bookmarks

Only needed if the app is sandboxed. v1 ships outside the App Store, unsandboxed, Developer ID signed. Leave a `bookmark` module stub with a TODO; do not implement now.

## 7. Packaging — `scripts/package.sh`

1. `cargo build --profile dist -p vault-app` (fat LTO, stripped, dSYM copied next to the bundle)
2. Assemble `Vault.app/Contents/{MacOS,Resources,Info.plist}`; Info.plist sets `LSMinimumSystemVersion 15.0`, `NSFaceIDUsageDescription` (required even for Touch ID), `CFBundleIdentifier`, `NSHighResolutionCapable`.
3. `codesign --deep --options runtime --timestamp --entitlements entitlements.plist --sign "Developer ID Application: …"`. Entitlements: `com.apple.security.cs.allow-jit` **not** needed.
   - `scripts/entitlements.plist` stays empty for unsigned and dev builds.
   - For a Touch-ID-capable Developer ID build:
     - `scripts/check-entitlements.sh --render` fills `scripts/entitlements.plist.in` from `VAULT_TEAM_ID` with exactly `com.apple.application-identifier = <TEAMID>.dev.vault.app`, `com.apple.developer.team-identifier` and `keychain-access-groups = [<TEAMID>.dev.vault.app]` (what the data-protection keychain needs, §2);
     - `package.sh` embeds the Developer ID provisioning profile from `VAULT_PROVISION_PROFILE` as `Contents/embedded.provisionprofile` after checking its team, App ID and keychain group;
     - the signed app's entitlements must equal the rendered file.
   - Setup and the Touch ID verification checklist: `docs/signing.md`. Until the owner runs it, Touch ID remains unverified on real hardware.

3b. `scripts/check-entitlements.sh <app>` runs on the signed bundle and fails the build if the signature lacks the hardened-runtime flag or if any of these is set: `com.apple.security.get-task-allow`, `cs.disable-library-validation`, `cs.allow-dyld-environment-variables`, `cs.allow-unsigned-executable-memory`, `cs.allow-jit`, `cs.debugger`, `cs.disable-executable-page-protection`.
   - The deny-list is independent of, and runs before, the equality check against the rendered entitlements file, so a forbidden key added to that file by mistake still fails.
   - Entitlements are read only with `codesign -d --entitlements - --xml`, and a failed extraction or unparsable output fails the check.
   - `package.sh` deletes the previous dist binary and dSYM, builds with an explicit `--target-dir` and copies from that same path, so a build redirected by `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET` or a cargo config fails at the copy instead of signing a stale binary.
   - `--skip-sign` skips the check; `--dry-run` prints it.

4. `xcrun notarytool submit … --wait`, `xcrun stapler staple`, for the app and again for the signed dmg.
   - Credentials: a notarytool keychain profile (`VAULT_NOTARY_KEYCHAIN_PROFILE`) is the release path, created once by the owner outside the script with the interactive `xcrun notarytool store-credentials <profile> --apple-id … --team-id …`, which prompts for the password so it never appears on a command line.
   - The Apple-ID environment-variable fallback remains but is not preferred: it prints a warning, passes `--no-validate` so no network round trip happens while the password is on argv, and the password is still visible in the process listing for the duration of that command (seconds).
   - `--dry-run` prints credentials as `***`.
   - The script takes the `VAULT_NOTARY_*` values into shell variables that are not exported and removes them from its environment before the build, so cargo, the build scripts and proc macros of dependencies, codesign and the dmg tools never see them; only the notarytool calls get them.
5. Produce a `.dmg` with `create-dmg` or `hdiutil`.

Signing identity and notarization credentials come from env vars; the script fails loudly if they're missing. Never commit them.

## 8. Tests

Most of this crate can't run on CI without hardware. Required:
- `Clipboard` round-trip (write, read back via NSPasteboard, clear, assert empty) — runs on any Mac.
  - The tests never read or write the general pasteboard: a `test-support`-only guard, `Clipboard::test_use_private_pasteboard()`, sends that thread's `Clipboard` calls to a pasteboard with a unique name, released when the guard drops.
  - Each test asserts that the general pasteboard's change count is the same before and after (so copying something while they run fails them; a false alarm).
  - Reason: a test that saves the developer's clipboard and writes it back leaves a new, unmarked entry that no timed clear, lock or launch check would ever remove.
  - The feature is enabled only by this crate's own dev-dependency and is not in a non-test build of the app or the CLI.
  - The this-Mac-only option cannot be read back from a pasteboard and is not asserted.
- `ICloudHooks::is_evicted` on a non-ubiquitous temp path → false.
- `pin` on a symlink leaves the target's access time unchanged; on a FIFO it returns promptly.
- `strip_acl`: an inherited entry is removed and the mode kept; a file without an ACL is a no-op; a rename does not bring the entry back; a file whose ACL cannot be cleared (immutable) is an error with the entry still there.
- `Biometric` has an `#[ignore]`d integration test that enrolls/unlocks/unenrolls with a throwaway vault id; run manually.
- Everything else gets a stub implementation behind `cfg(not(target_os = "macos"))` or a `stub` feature so `vault-app` compiles on Linux CI with Touch ID reported unavailable.
