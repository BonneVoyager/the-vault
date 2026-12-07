# 04 — `vault-macos`: platform integration

The only crate allowed `unsafe` and macOS-only dependencies. Everything here is behind a small trait or function so `vault-app` can be built with stub impls on CI machines without a Secure Enclave.

Dependencies: `vault-core` (path), `thiserror` (`MacError`), `uuid` (device id, v4), `dirs` (Application Support path), `tracing` (device-id fallback warning), `secrecy` (`write_concealed` input), `ciborium` (Touch ID Keychain payload, §2.1d), `rqrr` (QR decoding, no `img` feature), and on macOS only `objc2`, `objc2-foundation`, `objc2-app-kit`, `objc2-local-authentication`, `objc2-security` (Keychain, Secure Enclave), `objc2-core-foundation`, `objc2-core-graphics`, `objc2-service-management`, `block2` (open-panel completion handler, §3b), `libc`, `zeroize` (QR scan buffers) (spec aligned to code 2026-11-19; completed 2026-11-21, bug hunt L4; `block2` added 2026-11-27, bug hunt L2). Pin all with `=` (this crate overrides the CLAUDE.md caret rule).

Minimum target: macOS 15 (passkey PRF needs it; `LSMinimumSystemVersion 15.0`).

## 1. Device identity

`device_id() -> Uuid` — generated once, stored in `~/Library/Application Support/<bundle id>/device_id`. Used as `device_id` in items and in the Dropbox conflict pattern. Not secret.

### 1b. Host facts (2026-11-12)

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
   a. Load Keychain item → { slot_id, ciphertext, domain_state }; a missing domain_state (older item) returns BiometryChanged, forcing a re-enroll (spec aligned to code 2026-11-19)
   b. SecKeyCreateDecryptedData with the SE private key. The OS prompts Touch ID (LAContext with reason "Unlock <vault name>", the name through `text::sanitize_line` and cut at 60 characters, security review 2026-11-28 I-26).
   c. vault.unlock_with_kek(slot_id, kek); zeroize kek.
3. On "Disable Touch ID" or on biometry change (BiometryCurrentSet invalidates the key → decryption errors):
   a. remove Keychain item, delete SE key, vault.remove_slot(slot_id) (requires master password).
```

Policy, enforced by `vault-app`, not here:
- Master password required after reboot (detect via boot time), after 7 days, and after 5 failed Touch ID attempts. The failure counter resets only on a password unlock; creating a vault counts as a password unlock. If boot time cannot be read, require the password (fail closed). A recorded last password unlock more than 5 minutes in the future (clock skew allowance) also requires the password: an edited policy entry or a corrected clock must not make the 7-day and reboot rules pass forever. The policy entry itself is not yet authenticated (follow-up: keep it in the Keychain and compare `kern.bootsessionuuid` instead of boot times). Since 2026-11-30 the entry is bound to the vault's key, not just its plaintext id: it carries the vault's `local_state_tag` and is read, reset or removed only for a session whose unlocked vault reproduces that tag, so a different file carrying the same id cannot reset the clock or the failure count, and a failed Touch ID attempt never removes or invalidates an enrolment before a password unlock of the owning vault (security review 2026-11-28 L-39; rules in 05 §2.3 "This Mac's per-vault state"). Enrolment adds the slot with `try_add_enclave_slot` and reports a refusal (the 256-slot cap of 01 §1) as "Could not enable Touch ID: <error>".
- Touch ID can be enabled only after a successful master-password unlock in this session.
- Touch ID is offered and used only for a vault file at the current format version (owner decision 2026-12-05, I-27; rules and texts in 05 §2.2 "no Touch ID below the current format"): an older file needs the master password once, which upgrades it.
- `rotate_vault_key` drops the enclave slot; Touch ID must be re-enrolled afterwards. Biometry change is detected by comparing the stored `LAContext.domainState.biometry.stateHash` (macOS 15 API; byte-identical to the deprecated `evaluatedPolicyDomainState` it replaced on 2026-11-01, so earlier enrolments stay valid; a nil hash counts as changed); on mismatch the enrolment is stale and the user re-enrols. The stored value is only ever compared for equality, so a future API change costs one re-enrol, never a lockout. A temporarily unavailable sensor (LAError `BiometryNotAvailable`, e.g. lid closed on an external display) maps to `MacError::NotAvailable`: the enrolment stays valid, the attempt does not count toward the 5-failure limit, and the app asks for the master password this once. `BiometryChanged` is reserved for states where the enrolment itself is unusable: `BiometryNotEnrolled`, a domain-state mismatch or missing stored domain state, and a missing or invalid enclave key (`errSecItemNotFound`, `errSecInvalidKeyRef`).

**Authenticated policy entry (owner decision 2026-12-04; security review 2026-11-26 M-03, 2026-12-04 I-28 and L-56).** The policy state in settings.json (`last_password_unlock_at`, the failed-attempt counter, the boot time it was written under, the `password_changed` mark) was only a hint: editing the file passed. Now, at every PASSWORD unlock (and at creation) the app writes the entry together with (a) the ids of the header's `password` slots, sorted, and SHA-256 of the KDF salt, as they are in the header just opened, and (b) `mac = local_state_mac(msg)` (01 §3), where `msg` is the canonical CBOR encoding of the array `["vault/touch-policy/v1", vault_id, key_epoch, last_password_unlock_at, failed_attempts, boot_time or null, password_changed (bool), [sorted password slot ids], sha256(kdf salt)]`. Before an unlock the entry is still read as a hint, exactly as before (the key is not available): a missing entry, a missing or malformed MAC, or a hint that already fails the policy means the password is required and Touch ID is not offered. Right after EVERY Touch ID unlock, with the vault key now in memory, the app (1) verifies the MAC over the stored entry and (2) compares the stored password slot ids and salt hash with the header just opened. If the MAC fails, or the ids or the salt hash differ (the master password or its KDF settings were changed, on this Mac or another, since the last password unlock here: this also covers a Mac that was locked, closed or quitting when the change arrived, which gets no `PasswordChangedElsewhere` event), the app locks at once, sets the password requirement of 05 §2.2 and shows its notice; nothing the session read is shown first. Failed Touch ID attempts keep being counted in the entry without a new MAC (the app has no key then); the count is therefore covered only up to the last password unlock, and a replay of an older, validly MACed entry can at most reset that counter and can never extend the 7-day window, because `last_password_unlock_at` is inside the MAC and is checked against the clock and the boot time as before. Stated limit: an attacker who can both write settings.json and present the enrolled finger gains nothing new; one who can only write the file can no longer keep Touch ID alive past the policy or hide a password change. **As built (spec aligned to code 2026-12-05).** The entry is sealed at every password PROOF, not only at a password unlock: password unlock, creation, the unlock-screen restore that opens the file, enabling Touch ID, a successful Change Password or Re-calibrate, and the re-entered password after a re-key; each restarts the 7-day clock. The failure counter is split: the sealed `failed_attempts` is the baseline at sealing (always 0) and the running count of failed Touch ID attempts is kept beside the entry, outside the MAC (no key is available when an attempt fails); the policy uses their sum, so editing the running count down gains attempts only inside the sealed 7-day and boot window. The sealed `password_changed` is always false (the requirement itself is the `password_changed` mark of 05 §2.2; a deleted mark is caught by the slot comparison). The sealed `boot_time` is covered by the MAC but not compared: the reboot rule compares the sealed `last_password_unlock_at` with the current boot time, which is the stronger test. `sha256(kdf salt)` is over the header's 32-byte salt. The message is the ciborium encoding of the 9-element array (definite lengths, shortest integers, ids as 16-byte strings sorted bytewise; the label is the array's first element, which is what 01 §3 means by "starts with"); two vectors are pinned in the tests. An entry without a MAC, slot ids or salt hash (written by an older build) reads as not enrolled until the next password unlock seals it: after updating, one password unlock and no new text. A foreign session never seals. Known mismatches in wording, accepted: after a restore that replaced the file (`Replaced`) with a backup whose password slots differ, and after a password change on THIS Mac whose save was deferred, the first Touch ID unlock is refused once with the "changed on another Mac" notice.

**Who may remove Keychain material (security review 2026-12-04 I-31).** This Mac removes a vault id's Keychain item and enclave key only for a session holding its own Touch ID entry for that id (stale cleanup, format upgrade, its own key replacement), or on Disable or "Use this vault on this Mac"; with no entry or another file's entry, never. Before, a look-alike file with the same vault id could remove the real item when settings.json had no entry for that id.

### 2b. Passkey unlock (post-phase-5, macOS 15)

Uses `ASAuthorizationPlatformPublicKeyCredentialProvider` with the PRF extension. Enrol: register a passkey for `rp_id` with `prf_salt` → `(credential_id, prf_output)`; derive the KEK per `01` §2 and `vault.add_passkey_slot(...)`. Unlock: assertion with `prf_salt` → `prf_output` → KEK → `unlock_with_kek`. The passkey syncs through iCloud Keychain, so a second Mac needs no extra enrolment. Constraints: a native app may only use an `rp_id` it is associated with, which means an Associated Domains entitlement and an `apple-app-site-association` file hosted on that domain (owner to choose the domain); the PRF output must be verified identical across devices before cross-device unlock is advertised. API: `Passkey::register(vault_id, prf_salt) -> Result<(Vec<u8>, SecretVec<u8>), MacError>`, `Passkey::assert(credential_id, prf_salt, reason) -> Result<SecretVec<u8>, MacError>`, `Passkey::available() -> bool`.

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

`vault-app` schedules `clear_if_unchanged` after the configured delay (default 30 s). Also clear on lock. **Leftover after a crash (security scan 2026-12-05 finding 55, owner decision 2026-12-05).** The change count of our entry used to live only in process memory, so a crash, a kill or a power loss inside the window left the copied secret on the pasteboard. Each successful secret copy now writes `~/Library/Application Support/<bundle id>/clipboard.json` = `{"change_count": i64, "boot_time": unix secs}` (0600, written like `settings.json`, 05 §1; never the text, its length, the item or the field); the timed clear, lock, quit and noticing that another app wrote since remove it. At launch, before settings load and the first window and without a vault, the app clears the pasteboard only if the record is a regular file of at most 1 KiB with exactly those two keys, its boot time equals the current one to the second (an unreadable boot time never matches and writes no record), the pasteboard's change count still equals the recorded one, and the entry carries the concealed type (`Clipboard::has_concealed_type`); the record is removed in every case. A failed record write never fails the copy. Stated limits: a crash between the pasteboard write and the record write leaves the entry unmarked; a stepped wall clock moves the reported boot time, so the record is then skipped and the entry stays; the change counter restarts with a new login session or pasteboard-server restart in the same boot, so another app's concealed entry that lands on exactly the recorded count, or a first instance's live copy when a second Vault instance launches, can be cleared early (it errs toward clearing a concealed entry, never toward keeping ours); the record write (two fsyncs and a rename) runs on the main thread after each copy. Every copy of a secret in the app goes through this path, including the input's own ⌘C/⌘X (security review 2026-11-17): in a revealed password, PIN or one-time-code editor input (unknown-kind inputs get no reveal toggle, stay masked, and ⌘C copies nothing (spec aligned to code 2026-11-19)), Copy and Cut copy the selection (or the whole value when nothing is selected) through the concealed, this-Mac-only, auto-clearing path; Cut needs a selection and then deletes it (with nothing selected it does nothing, like the toolkit); every revealable master-password input (create, change, the Touch ID, re-calibrate and rotate-key prompts, backup viewer, Settings restore, sync banners) refuses Copy and Cut outright. Notes are plain by 05 §2.3. The generator preview is cleared on lock.

### 3b. Screen capture (best effort)

`window::exclude_app_windows_from_capture() -> usize` sets `NSWindow.sharingType = .none` on every app window; `vault-app` calls it on the main thread whenever a window is created. Apple documents this constant as legacy and says it must not be relied on to hide content, so it is set as best effort only and never described to the user as protection.

`window::set_min_content_size_for_view(ns_view: NonNull<c_void>, width: f64, height: f64) -> bool` (unsafe; the view pointer comes from gpui's raw window handle) and `window::set_key_window_min_content_size(width: f64, height: f64) -> bool` (2026-10-31) set `contentMinSize` on that one window when it is titled, not an `NSPanel` and not a sheet; false off the main thread, off macOS, or when the filter fails. Never applied to every window, so item-detail windows keep their own minimum.

`panel::choose_file_async(extensions: &[&str], prompt: &str, done: impl FnOnce(Option<PathBuf>) + 'static) -> bool` (2026-10-31; made non-blocking 2026-11-27 for security review 2026-11-26 M-04) opens an `NSOpenPanel` in its own window through `beginWithCompletionHandler` (block2) for one file (no directories, aliases resolved, `prompt` as the button title) limited to the lowercased, deduplicated `extensions` via the deprecated but still honoured `allowedFileTypes`, because gpui's path prompt has no type filter. It never runs a modal loop: gpui-pre runs every foreground task from a main-dispatch-queue callback, and a `runModal` inside one starved every other main-queue callback (the auto-lock tick, the clipboard-clear timer, redraws) until the panel closed, which is what M-04 was (`tests/modal_queue.rs` keeps the evidence). `done` is called once, on the main thread, with the path or None on cancel, after the per-thread panel slot is freed; the call returns false and never calls `done` off the main thread, off macOS, for an empty extension list, or while a panel is already up (one panel at a time, shared by the icon picker and the QR scan). `panel::cancel_open_panel()` dismisses the running panel, if any, delivering None synchronously; the app calls it from `lock`, and its callback only schedules work, never updates state inline, so the synchronous delivery inside `lock` is safe. The app uses the panel for the icon picker and the QR scan (png, jpg, jpeg) and still verifies the file by magic bytes and refuses symlinks on both paths. AppKit grows a window that is smaller than the new minimum. `vault-app` calls it on every sidebar toggle (820 expanded, 600 collapsed) because gpui sets a window minimum only at creation.

### 3c. QR scan from an image file

`qr::scan_qr_from_image_file(path)` reads the file through the capped reader (non-blocking open, regular file only after `fstat`, and since 2026-12-07 no final symlink followed: a symlink is the error "could not read image: symbolic link refused", security scan 2026-12-05 finding 65), then accepts only content whose first bytes are the PNG signature (`89 50 4E 47 0D 0A 1A 0A`) or the JPEG SOI marker (`FF D8 FF`); anything else returns `Ok(vec![])` (no code found) without reaching ImageIO, so the system decoder never sniffs the other formats it supports inside the unlocked process (security review 2026-11-26 L-08; the app filters its open panel to PNG and JPEG and checks the same bytes). A file with a valid signature that ImageIO cannot decode is still a read error. The rqrr decode runs under `no_code_on_panic` (`catch_unwind`): a decoder panic on a malformed render is reported as no code found instead of aborting the process (L-07). Scan buffers are zeroized. **Limits (security scan 2026-12-04, L-35 still open).** Images over 24,000,000 pixels or 8192 px per side are refused (`MAX_IMAGE_SIDE`; the app also refuses them from the header before calling in, with "Could not read the image"); the limit is checked on the header and again on the bitmap actually decoded. The rqrr decode is NOT time-bounded: crafted images within the limits keep it busy for minutes or longer (measured on an M1 Pro, release build: a grid of 1,600 fake finder patterns at 567 px, 15 s; thin vertical stripes at 2048 px, 55 s, growing with the cube of the side), all inside the one call `PreparedImage::detect_grids`, which exposes no stage to check a deadline at, so downscaling, a candidate cap or a deadline between stages cannot bound it. Callers run it off the UI thread with their own deadline: the app gives up after 10 s and refuses new scans with "Still finishing the previous scan." until the abandoned decode returns (never a second thread), so one hostile image costs one core and the scan feature until it finishes or the app quits. A hard limit needs a work budget inside rqrr (a fork) or a killable helper process (owner decision pending). The two reproductions are ignored tests: `hostile_finder_pattern_grid_is_time_bounded`, `hostile_stripes_are_time_bounded`.

## 4. iCloud eviction (`CloudHooks` impl for `vault-sync`)

```rust
pub struct ICloudHooks;
impl CloudHooks for ICloudHooks {
    fn is_evicted(&self, path) -> bool
        // NSURL.resourceValuesForKeys([NSURLUbiquitousItemDownloadingStatusKey])
        // evicted ⇔ status == NSURLUbiquitousItemDownloadingStatusNotDownloaded
        // non-ubiquitous paths → false
    fn ensure_downloaded(&self, path, timeout)
        // NSFileManager.startDownloadingUbiquitousItemAtURL, then poll status every 250 ms until Current, Downloaded or timeout (spec aligned to code 2026-11-19)
    fn pin(&self, path)
        // no public API to pin; best-effort: touch the file's atime hourly while the app runs
}
```

The pin never follows a link and never downloads (security scan 2026-12-05 finding 27, 2026-12-07; before, it touched whatever the path led to): each tick opens the path without following a final symlink and without blocking, goes on only for a regular file after `fstat`, and sets the access time through that descriptor, leaving the modification time alone; anything else is skipped silently. The pin thread turns off materialisation of evicted files for itself (thread-scoped I/O policy, set every tick) and skips the tick when that cannot be set. Stated limits: only the last path component is no-follow (a symlinked parent folder or a hard link can still redirect the touch to another file the user can open); the behaviour on a really evicted iCloud file is not verified on hardware; the non-macOS stub checks by path (`symlink_metadata`, regular file only) and keeps a small check-to-open race.

### 4b. Plaintext files and inherited ACLs (security scan 2026-12-05 findings 40 and 81, owner decision 2026-12-06)

`acl::strip_acl(file: &std::fs::File) -> std::io::Result<()>` removes every ACL entry from an open file, so a plaintext export or a decrypted attachment created in a folder whose ACL has inheritable entries is not readable by other accounts despite mode 0600. Through the descriptor only; mode bits unchanged; a file without an ACL is a no-op; a filesystem that reports no ACL support when the ACL is READ returns Ok (FAT and exFAT report "no ACL" there); once entries were found, every failure to clear them, "not supported" included, is an error, and the result is re-read so entries that remain are an error too. Nothing off macOS. macOS applies inheritance when a file is created, not when it is renamed (pinned by `rename_does_not_reapply_inheritance`, APFS; not checked on SMB or NFS), so callers strip the temp file and then rename it into place. Caller contract: call it right after creating the file and BEFORE writing any plaintext, and treat an error as "do not write". Accepted limit (orchestrator's choice 2026-12-07, open to the owner): a process of another account that opens the temp file between its creation and the strip keeps a readable descriptor; closing that window would need a private 0700 temp folder stripped before the file is created in it. The five `acl_*` calls are declared by hand from `<sys/acl.h>` (libc does not bind them on macOS); no new dependency.

Detecting "is this path inside iCloud Drive": any path under `~/Library/Mobile Documents` is true (covers files that do not exist yet), otherwise the `NSURL.isUbiquitousItemKey` resource value (spec aligned to code 2026-11-19), used only as the last step of the provider label in 03 §1 (which also drives the cloud-folder line of the CSV export confirm, 05 §2.5), because File Provider folders under `~/Library/CloudStorage` also report ubiquitous (bug fixed 2026-10-31). Dropbox needs nothing special (it keeps a real file on disk; smart sync placeholders are handled by the file provider transparently on 15+).

## 5. Idle and lock triggers

```rust
pub fn seconds_since_user_input() -> f64;          // CGEventSourceSecondsSinceLastEventType(kCGEventSourceStateHIDSystemState, kCGAnyInputEventType)
pub fn on_screen_locked(cb: impl Fn() + Send + 'static) -> Subscription;   // NSDistributedNotificationCenter "com.apple.screenIsLocked", DeliverImmediately
pub fn on_will_sleep(cb: impl Fn() + Send + 'static) -> Subscription;      // NSWorkspace.willSleepNotification
pub fn on_user_switched(cb: impl Fn() + Send + 'static) -> Subscription;   // NSWorkspace.sessionDidResignActiveNotification (fast user switch)
pub fn boot_time() -> SystemTime;                                            // sysctl kern.boottime
```

`Subscription` is a `#[must_use]` guard that removes the observer on drop; drop it on the main thread. Callbacks run on the main thread.

### 5b. Dock visibility (2026-11-08)

```rust
pub fn set_dock_icon_visible(visible: bool) -> bool;   // NSApp.setActivationPolicy(.regular | .accessory); returns the AppKit result
pub fn dock_icon_visible() -> bool;                     // NSApp.activationPolicy() == .regular
```

Main thread only. Switching to `.accessory` hides the Dock icon and the menu bar; switching back to `.regular` restores both. After switching to `.regular` the caller re-activates the app so the menu bar is drawn. Non-macOS stubs return `false`.

Launch Services puts the Dock icon back whenever a bundle without `LSUIElement` is opened again from Finder or Spotlight while running (owner report 2026-11-08: the padlock stayed, the Dock icon returned). Therefore `scripts/Info.plist` sets `LSUIElement = true` and the app sets `.regular` itself at startup when "Show Vault in Dock" is on (so the Dock icon still appears for the default). The app also goes through gpui `App::set_activation_policy` (not AppKit directly) so gpui's own cached policy agrees and is never re-applied as Regular, and, as a belt-and-braces step, the reopen handler sets the accessory policy again only when the Dock icon is off and the live policy (`dock_icon_visible()`) has become Regular; it no longer sets it on every reopen, because setting the policy just before activating is a suspected cause of the window opening behind other apps (spec aligned to code 2026-11-30).

### 5c. Menu bar status item (2026-11-08)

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

Main thread only; callbacks run on the main thread. Button image: a template (monochrome, follows the menu bar colour) padlock glyph, closed when locked and open when unlocked, 18 pt, SF Symbols `lock.fill` / `lock.open.fill` via `NSImage::imageWithSystemSymbolName`, with a padlock drawn in code (18 × 18, template) as the fallback when the symbol is unavailable; the accessibility description "Vault, locked" / "Vault, unlocked" is set on the image. Left click runs `open`. Right click or Control-click pops a native `NSMenu`: "Open Vault" (runs `open`) or, while the app reports its main window shown (`window_shown` at install, then `set_window_shown`), "Hide Vault" (runs `hide`; owner decision 2026-11-24, option A), then "Lock" (unlocked) or "Unlock…" (locked), a separator, "Quit Vault"; the menu is attached only for the duration of the click so the left click keeps its action (always `open`). Non-macOS stubs: `install` returns `Err(MacError::NotAvailable)`, `set_locked` and `set_window_shown` are no-ops.

**Coming to the front (2026-11-30, owner report: the window opened behind another app's window).** macOS 14 and later use cooperative activation: `activateIgnoringOtherApps:` is deprecated and its flag has no effect, and `NSApp.activate()` is a request that may be refused or arrive late; `makeKeyAndOrderFront` on an app that is not active orders the window in front of the app's own windows only. Therefore: a left click on the status item, its "Open Vault" item, or its "Unlock…" item (only while locked) requests activation with `NSApp.activate()` synchronously while the click is handled; "Hide Vault", "Lock", "Quit Vault" and the click that only pops the menu do not. Opening the main window from the status item or the Dock then calls `window::bring_key_or_main_window_to_front() -> bool` (main thread only; false off the main thread, on other platforms, or with no eligible window), which picks the key window if it is visible, not miniaturised, titled, not a panel and not a sheet, otherwise the frontmost such window, requests activation again and raises the window with `orderFrontRegardless`, then `makeKeyWindow` unless the window has a sheet attached (the sheet stays key) or cannot become key, so it appears above other apps' windows even before activation lands. Neither step changes the activation policy, hidden, closed or minimised windows, or any window property (`sharingType` included). The app calls the function from a task queued after gpui's own window activation, so the main window is the one picked (05 §2.5 is unchanged). Whether macOS grants activation for a real click cannot be tested; it is an eye check.

### 5d. Login-item launch detection (2026-11-10)

`vault_macos::launched_as_login_item() -> bool`. True when the current Apple Event is the `kAEOpenApplication` event whose `keyAEPropData` parameter is `keyAELaunchedAsLogInItem`, which `loginwindow` sets when it starts a login item registered through `SMAppService.mainAppService` (the documented check, also valid for the legacy login-items list). Safe objc2 over `NSAppleEventManager.sharedAppleEventManager().currentAppleEvent`, main thread only (`MainThreadMarker`; off-main → false), no `unsafe` beyond what the bindings need. The value is only meaningful while `applicationDidFinishLaunching` is on the stack, which is where gpui runs the `app.run` closure, so the app reads it once there, before any window code, and does not keep it (nothing after startup needs it). False on non-macOS, when there is no current event, when the event has no such parameter (Finder, Spotlight, `open`, a `cargo run` binary), and on any error. Not spec'd as a stable guarantee of macOS: if it ever returns false on a real login launch, the fallback is the ordinary startup with a window (05 §2.5).

## 6. Security-scoped bookmarks

Only needed if the app is sandboxed. v1 ships outside the App Store, unsandboxed, Developer ID signed. Leave a `bookmark` module stub with a TODO; do not implement now.

## 7. Packaging — `scripts/package.sh`

1. `cargo build --profile dist -p vault-app` (fat LTO, stripped, dSYM copied next to the bundle) (spec aligned to code 2026-11-19)
2. Assemble `Vault.app/Contents/{MacOS,Resources,Info.plist}`; Info.plist sets `LSMinimumSystemVersion 15.0`, `NSFaceIDUsageDescription` (required even for Touch ID), `CFBundleIdentifier`, `NSHighResolutionCapable`.
3. `codesign --deep --options runtime --timestamp --entitlements entitlements.plist --sign "Developer ID Application: …"`. Entitlements: `com.apple.security.cs.allow-jit` **not** needed. `scripts/entitlements.plist` stays empty for unsigned and dev builds; for a Touch-ID-capable Developer ID build (security review 2026-11-26 I-01, groundwork 2026-11-27) `scripts/check-entitlements.sh --render` fills `scripts/entitlements.plist.in` from `VAULT_TEAM_ID` with exactly `com.apple.application-identifier = <TEAMID>.dev.vault.app`, `com.apple.developer.team-identifier` and `keychain-access-groups = [<TEAMID>.dev.vault.app]` (what the data-protection keychain needs, §2), `package.sh` embeds the Developer ID provisioning profile from `VAULT_PROVISION_PROFILE` as `Contents/embedded.provisionprofile` after checking its team, App ID and keychain group, and the signed app's entitlements must equal the rendered file. Setup and the Touch ID verification checklist: `docs/signing.md`. Until the owner runs it, Touch ID remains unverified on real hardware.
3b. `scripts/check-entitlements.sh <app>` runs on the signed bundle and fails the build if the signature lacks the hardened-runtime flag or if any of these is set: `com.apple.security.get-task-allow`, `cs.disable-library-validation`, `cs.allow-dyld-environment-variables`, `cs.allow-unsigned-executable-memory`, `cs.allow-jit`, `cs.debugger`, `cs.disable-executable-page-protection`. The deny-list is independent of, and runs before, the equality check against the rendered entitlements file, so a forbidden key added to that file by mistake still fails; entitlements are read only with `codesign -d --entitlements - --xml`, and a failed extraction or unparsable output fails the check (security review 2026-11-28 L-46: the deny-list had gone missing from the script and the old `:-` form is being retired). `package.sh` deletes the previous dist binary and dSYM, builds with an explicit `--target-dir` and copies from that same path, so a build redirected by `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET` or a cargo config fails at the copy instead of signing a stale binary (L-45). `--skip-sign` skips it; `--dry-run` prints it.
4. `xcrun notarytool submit … --wait`, `xcrun stapler staple`, for the app and again for the signed dmg (spec aligned to code 2026-11-19). Credentials: a notarytool keychain profile (`VAULT_NOTARY_KEYCHAIN_PROFILE`) is the release path, created once by the owner outside the script with the interactive `xcrun notarytool store-credentials <profile> --apple-id … --team-id …`, which prompts for the password so it never appears on a command line. The Apple-ID environment-variable fallback remains but is not preferred: it prints a warning, passes `--no-validate` so no network round trip happens while the password is on argv, and the password is still visible in the process listing for the duration of that command (seconds, not the "milliseconds" the script claimed until 2026-11-30; security review 2026-11-28 I-22). `--dry-run` prints credentials as `***`.
5. Produce a `.dmg` with `create-dmg` or `hdiutil`.

Signing identity and notarization credentials come from env vars; the script fails loudly if they're missing. Never commit them.

## 8. Tests

Most of this crate can't run on CI without hardware. Required:
- `Clipboard` round-trip (write, read back via NSPasteboard, clear, assert empty) — runs on any Mac.
- `ICloudHooks::is_evicted` on a non-ubiquitous temp path → false.
- `pin` on a symlink leaves the target's access time unchanged; on a FIFO it returns promptly (2026-12-07).
- `strip_acl`: an inherited entry is removed and the mode kept; a file without an ACL is a no-op; a rename does not bring the entry back; a file whose ACL cannot be cleared (immutable) is an error with the entry still there (2026-12-07).
- `Biometric` has an `#[ignore]`d integration test that enrolls/unlocks/unenrolls with a throwaway vault id; run manually.
- Everything else gets a stub implementation behind `cfg(not(target_os = "macos"))` or a `stub` feature so `vault-app` compiles on Linux CI with Touch ID reported unavailable.
