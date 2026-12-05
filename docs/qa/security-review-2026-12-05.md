# The Vault security review

**82 findings from 30 completed Daybreak reviews** · 10 high · 55 medium · 15 low · 2 informational

This report consolidates all 127 finding entries from the completed reviews. It uses Daybreak’s eighth saved consolidation checkpoint. The parent scan stalled before finalization. Severity and confidence are the checkpoint’s assessments.

## Scope and evidence

- Repository: `the-vault`. The scan reviewed the working tree at HEAD `fcd741d02d2b41795242155aa1ddcb91f33aad09`, including local edits. Its inventory contained 486 tracked or non-ignored paths.
- Scan ID: `46e6a6f9-9f05-448d-9091-465b530757d4`. Consolidation checkpoint SHA-256: `a68fdb7bdc355ad092e9b8839defc4d5b8013123edd2225ba9b73f305dec9eba`.
- Method: offline static source review. No application, regression test, macOS hardware check or cloud-provider verification was run as part of this review. Timing, deployment and platform assumptions appear with the relevant findings.

All evidence and test plans are embedded below. File paths and one-based line numbers refer to the scanned working tree. The checkout had advanced to `326948f732b9d0ea46d155dc95afc7b952492299` when this handoff was prepared. Verify the cited logic on the branch being fixed before changing code or closing a finding.

Findings retain their original checkpoint numbers across severity groups. Each entry identifies its contributing review and position (for example, R03.2 means review 3, entry 2). The evidence includes 422 checkpoint excerpts and 101 additional source-review excerpts with a different location, range or text. Some ranges overlap. Selected lines are marked. The appendix maps all 30 reviews to their findings.

Daybreak recorded regression tests for 75 combined findings. Tests for findings 23 and 24 were recovered from their contributing reviews. The five plans for findings 21, 22, 25, 26 and 57 were added for this handoff. All are proposed checks.

## Finding directory

[High (10)](#severity-high) · [Medium (55)](#severity-medium) · [Low (15)](#severity-low) · [Informational (2)](#severity-informational) · [Review map](#review-map)

| Severity | Finding | Checkpoint title |
|---|---:|---|
| High | [8](#finding-8) | Key re-verification can publish new credentials under a retired vault key |
| High | [40](#finding-40) | A shared macOS folder can grant other users read access to plaintext vault exports |
| High | [41](#finding-41) | A vault lock can leave an entered master password ready to submit |
| High | [44](#finding-44) | Literal vault CLI options expose passwords and TOTP seeds in process arguments |
| High | [53](#finding-53) | Replacing a selected folder can send plaintext vault exports to a different destination |
| High | [62](#finding-62) | A pending Touch ID unlock can open the vault after Vault requires the new master password |
| High | [64](#finding-64) | A vault switch can lose the password requirement from an attachment worker’s final save |
| High | [72](#finding-72) | Two-Mac QA can execute commands from the paired Mac on the controller |
| High | [77](#finding-77) | Backup recovery can write newer passwords under a retired vault key |
| High | [81](#finding-81) | Saving a decrypted attachment can give another macOS account read access |
| Medium | [1](#finding-1) | Imported credentials can become formulas in a vault export |
| Medium | [2](#finding-2) | Older vault formats can accept a selectively rolled-back item |
| Medium | [3](#finding-3) | Conflict cleanup can discard the recoverable copy of an attachment |
| Medium | [4](#finding-4) | The CLI can prune another vault key’s local recovery snapshots |
| Medium | [5](#finding-5) | A selected QR image can monopolize the scanner after timeout |
| Medium | [6](#finding-6) | One imported history timestamp can block a whole-vault restore |
| Medium | [7](#finding-7) | Accumulated sync conflicts can delay locking even a clean vault |
| Medium | [9](#finding-9) | Notarization fallback exposes a reusable password in process arguments |
| Medium | [10](#finding-10) | Copying selected vault text bypasses clipboard privacy and expiry |
| Medium | [11](#finding-11) | Imported passwords can block the desktop UI during strength analysis |
| Medium | [12](#finding-12) | A locked Mac can still unlock with Touch ID after a remote password change |
| Medium | [13](#finding-13) | An accepted import can prevent both saving and recovery of pending edits |
| Medium | [15](#finding-15) | A replayed vault can displace the local snapshot containing a newer credential |
| Medium | [16](#finding-16) | Editable settings can waive the master-password requirement for Touch ID |
| Medium | [17](#finding-17) | Displaying an imported note can exhaust the desktop app’s memory |
| Medium | [18](#finding-18) | A selected file can stall an attachment worker that holds the unlocked vault |
| Medium | [19](#finding-19) | A sync-folder conflict backlog can stall locking and unlocking |
| Medium | [20](#finding-20) | Manual backup can report success for a file the vault cannot reopen |
| Medium | [21](#finding-21) | Conflict files can stall the desktop during unlock |
| Medium | [23](#finding-23) | Replacing an open package directory can redirect autosave outside the sync folder |
| Medium | [24](#finding-24) | Copying a card number in the editor bypasses clipboard protection |
| Medium | [26](#finding-26) | A changed attachment path can hang a vault operation after the file check |
| Medium | [29](#finding-29) | A card field named Number can reveal a reusable one-time-password seed or a complete PIN |
| Medium | [30](#finding-30) | Lock leaves an unsubmitted master password usable on the unlock screen |
| Medium | [31](#finding-31) | A stalled CSV transfer can delay desktop vault locking and clipboard expiry |
| Medium | [32](#finding-32) | A second payment-card number in a 1Password import can appear in full |
| Medium | [33](#finding-33) | The CLI prints full numbers for legacy cards without an explicit reveal |
| Medium | [34](#finding-34) | CSV migration can put a concealed credential in the item list |
| Medium | [35](#finding-35) | A CLI edit can save an environment-supplied password as visible text |
| Medium | [36](#finding-36) | A sync-folder rescan can stall the desktop before any conflict is processed |
| Medium | [38](#finding-38) | A save can read an oversized sync file into memory during its final identity check |
| Medium | [39](#finding-39) | Items with many imported fields can repeatedly stall desktop sync |
| Medium | [42](#finding-42) | Library recovery can overwrite a newly arrived primary without saving a pre-restore copy |
| Medium | [43](#finding-43) | A sync update can reveal or copy a different password-history entry |
| Medium | [45](#finding-45) | A tag-heavy 1Password import can repeatedly stall the desktop vault |
| Medium | [46](#finding-46) | Sync can restore a password or PIN that was deleted from item history |
| Medium | [47](#finding-47) | Key rotation can remove recoverable attachments before the new vault is durable |
| Medium | [50](#finding-50) | Release builds pass the fallback Apple notarization password to build-time dependencies |
| Medium | [55](#finding-55) | A copied password can remain on the clipboard after Vault crashes |
| Medium | [56](#finding-56) | Quitting during key replacement can leave a copied secret past its expiry |
| Medium | [58](#finding-58) | Default CLI output can print a complete four-digit PIN on a card item |
| Medium | [60](#finding-60) | Two-Mac QA preflight can overwrite a file outside its test folder |
| Medium | [61](#finding-61) | Lock can report an unsaved edit as backed up when the recovery file holds a different value |
| Medium | [63](#finding-63) | Save Copy can write a decrypted attachment outside the directory selected in Finder |
| Medium | [66](#finding-66) | Conflicting recovery filenames can stall the desktop before the unlock screen appears |
| Medium | [67](#finding-67) | An imported item’s password history can stall the desktop detail view |
| Medium | [68](#finding-68) | Two-Mac QA can copy files outside its test folder when returning from offline mode |
| Medium | [69](#finding-69) | Copying an item from a pre-rotation backup reactivates its old attachment key |
| Medium | [70](#finding-70) | A password-typed 1Password login field can appear in the vault list |
| Medium | [71](#finding-71) | A CLI command for a deleted item UUID can read or change another item |
| Medium | [73](#finding-73) | A changed source file can stall custom-icon selection or CLI attachment import |
| Medium | [75](#finding-75) | Displaying an imported item with many password warnings can repeatedly stall the desktop |
| Medium | [78](#finding-78) | A local settings change can disable Touch ID on another Mac |
| Medium | [79](#finding-79) | A title edit after rollback can erase the backup containing a newer password |
| Medium | [80](#finding-80) | Running the macOS tests can leave a copied vault password on the clipboard after expiry or lock |
| Low | [14](#finding-14) | A slow save delays clipboard clearing and screen locking |
| Low | [22](#finding-22) | A corrupt primary can block desktop recovery from intact local backups |
| Low | [25](#finding-25) | A legacy CLI save can authenticate previously unverified nonpassword slots |
| Low | [27](#finding-27) | Periodic pinning can change a file’s access time outside the vault |
| Low | [28](#finding-28) | Valid legacy CLI vaults can accumulate snapshots outside retention |
| Low | [37](#finding-37) | A wide legacy item can delay opening a supplied vault |
| Low | [48](#finding-48) | Viewing an imported one-time-code field repeatedly consumes foreground processing time |
| Low | [51](#finding-51) | Previewing a small PNG attachment can allocate hundreds of megabytes for unused metadata |
| Low | [52](#finding-52) | Upgrading or rotating another vault can delete this Mac’s Touch ID enrollment |
| Low | [54](#finding-54) | An open attachment save dialog can show its filename after Vault locks |
| Low | [59](#finding-59) | CLI attachment retrieval exposes incomplete output before verification finishes |
| Low | [65](#finding-65) | A changed image path can prevent further QR imports before image decoding begins |
| Low | [74](#finding-74) | Adding an attachment in the CLI can hang or save a different file |
| Low | [76](#finding-76) | A backup item’s title can remain visible after Vault locks |
| Low | [82](#finding-82) | CLI repair can prune another vault key’s damaged-file evidence |
| Informational | [49](#finding-49) | The strength meter can label an eight-character password Good when its entropy is at most Fair |
| Informational | [57](#finding-57) | The README promises stronger screen-capture protection than Vault implements |

<a id="severity-high"></a>

## High severity (10)

<a id="finding-8"></a>

### Finding 8. Key re-verification can publish new credentials under a retired vault key

**High severity** · **High confidence** · Key transition authorization (CWE-345)  
Rule `vault.sync.key-continuity` · Source entries R01.8, R02.6

A holder of a retired vault key and its historical same-ID file can regain access to post-rotation items if they can write and read the synced package, the password still opens the competing file, and the user completes the desktop’s re-verification prompt.

**Root cause**

Password re-verification establishes that a supplied file opens under the password. It does not establish that the key protecting that file is an authorized successor. Cross-key reconciliation uses metadata authenticated within each file’s own key history, merges current items, and persists the resulting vault.

**Assessment**

- Severity — A retired-key holder with continuing access to synced storage could gain access to credentials created after rotation. The user must have a live newer-key session and complete password re-verification against the competing file.
- Confidence — The losing and winning key histories lack an independently authenticated succession relationship. Password verification opens the on-disk vault, the merge transfers live items into the selected state, and the desktop saves the result before its local ownership decision.

**Validation limits**

- The code documents the epoch as ordering for honest devices, not evidence that a different key is authorized (crates/vault-core/src/vault/merge.rs:146–162). An unchanged historical file with a lower epoch loses to the current header. The scenario requires a previously compromised raw key, compatible password slot, synchronized storage access and user interaction. No live vault was exercised.

**Suggested fix**

Require a key transition authenticated independently of the candidate key. Until continuity is established, preserve current items under the trusted key and keep any alternate-key file separate. A device-protected record of retired keys can also prevent their reuse.

**Regression tests from the checkpoint**

- Verify that presenting a retired-key file during an active newer-key session cannot publish newer items under the retired key, while authorized device-to-device rotation still succeeds.

#### Code evidence

**Password verification authorizes reconciliation** · `crates/vault-sync/src/synced.rs:463–467`

A successful password open leads directly to adoption of the different-key file.

```rust
if !password_path {
    return Err(SyncError::KeyMismatch);
}
match open(&self.locked) {
    Ok(theirs) => self.adopt_reverified(theirs),
```

**Active and reverified states are combined** · `crates/vault-sync/src/synced/reconcile.rs:964–970`

The method merges the existing decrypted vault into the reverified one before a trusted key-transition decision.

```rust
pub(super) fn adopt_reverified(&mut self, mut theirs: UnlockedVault) {
    let Some(ours) = self.unlocked.take() else {
        return;
    };
    theirs.set_device_id(self.device_id);
    let report = match theirs.merge_from(&ours) {
        Ok(r) => r,
```

**Missing items are copied across keys** · `crates/vault-core/src/vault/merge.rs:369–373`

An item absent from the historical file can enter the selected key state.

```rust
for (id, theirs) in &other.items {
    match self.items.get(id) {
        None => {
            self.items.insert(*id, theirs.clone());
            // Unbound keys must not become bound by our manifest.
```

**Successful reconciliation saves immediately** · `crates/vault-app/src/state/sync.rs:816–822`

If merging changed the vault, the worker publishes it before control returns to the local ownership check.

```rust
// The edits made during the mismatch could not be saved. Write them now,
// on this thread, so a lock, close or quit during the Argon2 window cannot
// drop them (vault-sync's `lock` only preserves them while mismatched).
let saved = match result {
    Ok(()) if vault.is_dirty() => Some(vault.save()),
    _ => None,
};
```

#### Additional excerpts from contributing reviews

**Password opens the candidate replica** · `crates/vault-sync/src/synced.rs:463–468`

Password success on the replacement invokes adoption when the current key failed.

```rust
if !password_path {
    return Err(SyncError::KeyMismatch);
}
match open(&self.locked) {
    Ok(theirs) => self.adopt_reverified(theirs),
    Err(VaultError::Tampered(kind)) => {
```

Source entry R02.6.

**Merged state becomes the active vault** · `crates/vault-sync/src/synced/reconcile.rs:977–985`

The merged vault becomes active and is marked for saving when its contents changed.

```rust
// `locked` is the on-disk version that `theirs` was opened from.
let peer = Freshness::of(&self.locked);
self.install(theirs);
self.locked_fallback = None;
// The adopted file may reference blobs that cleanup quarantined (M-02).
self.restore_quarantined_blobs();
// Our items that the disk lacked still need writing.
self.dirty = was_dirty || report.changed();
tracing::warn!("adopted the on-disk vault's keys after a key mismatch");
```

Source entry R02.6.

**Header choice also selects encryption key** · `crates/vault-core/src/vault/merge.rs:366–367`

The merge can take the peer's key along with its header. If the replacement wins, its own keys remain in the destination.

```rust
self.keys = Keys::from_vault_key(other.keys.vault_key.clone(), self.header.vault_id);
report.header_updated = true;
```

Source entry R02.6.

**Items encrypted under the selected key** · `crates/vault-core/src/vault.rs:2427–2431`

Serialization reseals the merged items with the currently installed item key.

```rust
for (id, item) in &self.items {
    let plain = format::encode_item_plain(item);
    let nonce = crypto::random_nonce();
    let aad = item_aad(version, vault_id, *id, item.modified_at);
    let ct = crypto::seal(&self.keys.item_key, &nonce, &aad, &plain);
```

Source entry R02.6.

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/synced/reconcile.rs:964–979`

<a id="finding-40"></a>

### Finding 40. A shared macOS folder can grant other users read access to plaintext vault exports

**High severity** · **Medium confidence** · Incorrect permission assignment for a sensitive file (CWE-732)  
Rule `inherited-plaintext-file-permissions` · Source entries R08.4

The desktop app and CLI create plaintext exports and attachment copies in the selected directory with mode 0600. On a macOS volume that applies inherited extended ACLs, a separate read grant can make the new file accessible to another principal with directory access.

**Root cause**

The writers create the inode in the destination directory. The CSV path reapplies POSIX owner-only bits before writing. The attachment and CLI paths also rely on mode bits. None of these operations verifies that the new inode lacks an independent effective ACL read grant before writing secret data.

**Assessment**

- Severity — A grantee who can read new files through an inherited ACL can receive every credential in a vault export. The user must export into a directory with that effective policy. Shared-folder membership alone does not establish access.
- Confidence — The application writers set POSIX mode only. The installed macOS chmod(1) reference documents distinct numeric mode and extended ACL operations, read access, file inheritance and removal of inherited entries. No destination ACL or effective cross-account read was tested.

**Validation limits**

- Requires an ACL-capable filesystem, an effective inherited read grant, and access to the destination path. A private destination without such a grant is unaffected. Filesystem implementations vary. No access-control list was changed or tested.

**Suggested fix**

Before writing plaintext on macOS, use the open descriptor to establish and verify owner-only effective access, including its extended ACL. Fail closed if the volume cannot provide the requested protection. Share the private-file writer across desktop and CLI.

**Regression tests from the checkpoint**

- On an ACL-capable macOS volume, verify the output and staging inode deny reads by a separate local test account even with an inheritable directory read grant.

#### Code evidence

**CSV export passes all live records** · `crates/vault-app/src/state/transfer.rs:228–232`

The selected directory receives an export of the unlocked vault.

```rust
let count = vault.items().count();
let bytes = export_csv(vault);
// Before the temp exists, so a crash mid-write is swept at the next start (I-20).
self.remember_plain_dir(path);
match write_private(path, &bytes.0) {
```

**CSV creates its temporary file at the destination** · `crates/vault-app/src/state/transfer.rs:74–79`

The inode is created under the parent directory’s inheritance policy.

```rust
let tmp_path = plain_temps::temp_path(dir, plain_temps::EXPORT_PREFIX);
let mut file = OpenOptions::new()
    .write(true)
    .create_new(true)
    .mode(0o600)
    .open(&tmp_path)?;
```

**Only POSIX permissions set before writing** · `crates/vault-app/src/state/transfer.rs:83–86`

The explicit permission change uses mode bits without examining extended ACL entries.

```rust
// The umask can only narrow the mode; set it anyway in case of odd ACL defaults.
file.set_permissions(Permissions::from_mode(0o600))?;
file.write_all(bytes)?;
file.sync_all()
```

**Attachment output uses the same mode-only assumption** · `crates/vault-app/src/state/attachments.rs:1160–1165`

The attachment is streamed to a new inode under the selected parent.

```rust
let tmp_path = crate::plain_temps::temp_path(dir, crate::plain_temps::SAVE_PREFIX);
let mut file = std::fs::OpenOptions::new()
    .write(true)
    .create_new(true)
    .mode(0o600)
    .open(&tmp_path)?;
```

**Decrypted chunks are written** · `crates/vault-app/src/state/attachments.rs:1175–1179`

This is the first plaintext write on the attachment path.

```rust
let n = reader.read(&mut buf)?;
if n == 0 {
    break;
}
file.write_all(&buf[..n])?;
```

**CLI private file creation** · `crates/vault-cli/src/main.rs:268–274`

CLI export staging and attach get both use this exclusive mode-only creation helper.

```rust
fn create_private(path: &Path) -> Result<fs::File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/transfer.rs:74–85`

<a id="finding-41"></a>

### Finding 41. A vault lock can leave an entered master password ready to submit

**High severity** · **High confidence** · Credential retained across an explicit lock boundary (CWE-226)  
Rule `credential-retained-across-lock` · Source entries R08.5

When the unlock form is already visible, an explicit app lock can leave its password field populated. If the owner had entered the complete correct password before locking, someone later allowed to use that macOS session can open the vault without knowing the password.

**Root cause**

Lock increments the session generation. The root keeps the unlock and creation forms alive and runs their transition logic when the screen changes. A second lock on an already visible form leaves the screen unchanged. The unlock input still supplies its value to normal authentication. The creation form likewise retains a suggested passphrase and its reveal setting.

**Assessment**

- Severity — The extra capability is access to the whole locked vault. It requires an uncommon conjunction: a complete unsubmitted master password, another lock event while the form remains visible, and later access to the same macOS session.
- Confidence — The source shows the persistent input entity, the precise cleanup conditions, and the submit handler. The UI was not exercised.

**Validation limits**

- The normal transition from an unlocked main window to the unlock form clears input. An incomplete password does not grant access. The finding concerns a vault explicitly locked before handoff; macOS login authentication continues to apply.

**Suggested fix**

On every new lock generation, clear credential input and undo history in both forms, and restore masking before the window can accept input again.

**Regression tests from the checkpoint**

- Lock while the unlock form contains an unsent value and verify the field is empty. Repeat from the creation form after requesting a suggested passphrase.

#### Code evidence

**The explicit lock advances a session generation** · `crates/vault-app/src/state.rs:1681–1684`

A repeated lock is observable even when the visible screen does not change.

```rust
self.cancel_replacement_for_lock();
self.protect_toast = false;
self.lock_gen = self.lock_gen.wrapping_add(1);
// A file panel opened in this session closes with it (M-04). Its callback only
```

**Only the main screen changes to the unlock screen** · `crates/vault-app/src/state.rs:1740–1743`

An already visible unlock or creation form stays mounted.

```rust
if self.screen == Screen::Main {
    self.screen = Screen::Unlock;
}
cx.notify();
```

**Unlock cleanup is conditioned on a screen transition** · `crates/vault-app/src/root.rs:218–224`

The root skips the lifecycle hooks on a repeated lock.

```rust
if screen != this.screen {
    let was_unlock = this.screen == Screen::Unlock;
    if this.screen == Screen::Unlock {
        this.unlock.update(cx, |u, cx| u.disappear(window, cx));
    }
    this.screen = screen;
    this.appear(window, cx);
```

**Local credential cleanup has its own narrower trigger** · `crates/vault-app/src/screens/unlock.rs:77–85`

This observer wipes the value on a key-replacement state change, independently of explicit lock events.

```rust
let (finishing_key, on_screen) = {
    let s = state.read(cx);
    (finishing_key(s), s.screen == Screen::Unlock)
};
if finishing_key != this.was_finishing_key {
    this.was_finishing_key = finishing_key;
    ui::clear_input(&this.password, window, cx);
    if !finishing_key && on_screen {
        ui::focus_input(&this.password, window, cx);
```

**Normal authentication reads the retained value** · `crates/vault-app/src/screens/unlock.rs:168–174`

The value is read from the surviving input before the handler clears it.

```rust
fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
    if self.state.read(cx).busy.is_some() || ui::input_is_empty(&self.password, cx) {
        return;
    }
    let password = ui::input_secret(&self.password, cx);
    ui::clear_input(&self.password, window, cx);
    self.state.update(cx, |s, cx| s.unlock(password, cx));
```

**Creation form watches calibration state** · `crates/vault-app/src/screens/choose.rs:84–96`

The creation observer likewise has no generation-based credential reset. Its suggestion handler can put the field into a revealed state.

```rust
cx.observe_in(&state, window, |this, state, window, cx| {
    let s = state.read(cx);
    let calibrating = s.busy == Some(Busy::Calibrating);
    let here = s.screen == Screen::Choose && this.step == Step::Create;
    if here && calibrating && !this.was_calibrating {
        // The form goes under the overlay: no caret left in a hidden field.
        window.blur(cx);
    } else if here && !calibrating && this.was_calibrating {
        // Creating failed (the passwords were cleared at submit): type again.
        ui::focus_input(&this.password, window, cx);
    }
    this.was_calibrating = calibrating;
    cx.notify();
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/screens/unlock.rs:74–85`

<a id="finding-44"></a>

### Finding 44. Literal vault CLI options expose passwords and TOTP seeds in process arguments

**High severity** · **High confidence** · information_disclosure (CWE-214)  
Rule `sensitive-command-line-argument` · Source entries R09.2

On a shared host, a user or monitoring service allowed to read process arguments can see the password or TOTP enrollment URI supplied to a literal add or edit option. The vault can still be waiting for its master password at that point.

**Root cause**

Both `add --totp` and literal field edits treat the reusable credential as part of the command invocation. Parsing the value into `SecretString` occurs inside the child process, after the launcher and operating system have received the original text.

**Assessment**

- Severity — An argument reader with no vault access can obtain a reusable account password or the secret needed to generate that account’s second factor. Exposure requires the literal input mode and access to the invocation.
- Confidence — The shipped command definitions accept literal credentials and the add and edit paths consume them. Host-specific process visibility and any retention of command history were not tested.

**Suggested fix**

Move secret-bearing input to a non-echoing prompt or protected input descriptor. Deprecate the literal TOTP option, and support setting and creating sensitive fields without a literal secret in the invocation.

**Regression tests from the checkpoint**

- Verify add and edit can receive passwords and TOTP seeds when only nonsecret field identifiers are present in the process arguments.

#### Code evidence

**Literal TOTP option and prompt alternative** · `crates/vault-cli/src/main.rs:179–184`

The public CLI accepts the enrollment URI as a process argument and provides a separate prompt mode.

```rust
/// Insecure on shared machines (visible in ps/history); prefer --totp-field.
#[arg(long, conflicts_with = "totp_field")]
totp: Option<String>,
/// Prompt for the TOTP URI (or read VAULT_ITEM_TOTP when --password-env is used).
#[arg(long)]
totp_field: bool,
```

**Unlock starts with the arguments already present** · `crates/vault-cli/src/main.rs:1017–1020`

A credential supplied in the invocation is present while the program obtains the master password.

```rust
Cmd::Add(a) => {
    let path = vault_path(&cli)?;
    let pw = master_password(&cli, false)?;
    let item_pw = if a.password_field {
```

**Literal field creation option** · `crates/vault-cli/src/main.rs:215–217`

Field creation accepts both a password kind and its value in one command-line argument.

```rust
/// Add a field: <kind>:<name>[=<value>]; kinds text, password, url, notes, email, section.
#[arg(long = "add", value_name = "KIND:NAME[=VALUE]")]
adds: Vec<String>,
```

**Password is an accepted field type** · `crates/vault-cli/src/edit.rs:103–108`

The literal field grammar explicitly supports reusable passwords.

```rust
let kind = match kind {
    "text" => FieldKind::Text,
    "password" => FieldKind::Password,
    "url" => FieldKind::Url,
    "notes" => FieldKind::Notes,
    "email" => FieldKind::Email,
```

**Literal field values enter the edit plan** · `crates/vault-cli/src/main.rs:1173–1176`

Converting the parsed literal to `SecretString` protects the in-process value only after the operating system has received the invocation.

```rust
for s in &a.sets {
    let (t, v) = edit::parse_target(s)?;
    plan.sets.push((t, SecretString::new(v)));
}
```

**Other locations cited by the checkpoint**

- `crates/vault-cli/src/main.rs:208–217`
- `crates/vault-cli/src/edit.rs:99–124`

<a id="finding-53"></a>

### Finding 53. Replacing a selected folder can send plaintext vault exports to a different destination

**High severity** · **High confidence** · Time-of-check time-of-use race on the plaintext destination (CWE-367)  
Rule `export-directory-toctou` · Source entries R12.2

The CSV export and Save Decrypted Copy dialogs remember the selected folder by path. If a folder writer can replace a directory component after selection, approving the dialog can publish the plaintext in another location. A synced destination can distribute the CSV and its reusable credentials to unintended recipients.

**Root cause**

The CSV flow classifies the parent directory at selection, and the cloud warning records its provider. The attachment flow records the chosen path alongside the item identifier. Both confirmations verify application state, after which each writer resolves the directory anew to create its plaintext temporary file and publish it. Substitution before creation suffices.

**Assessment**

- Severity — Where an untrusted collaborator can replace an ancestor of the selected folder, the vault can publish a full credential export into a different share accessible to that collaborator. The owner must initiate an export. Ordinary read access to a folder is insufficient.
- Confidence — Both desktop save flows retain only a pathname across a confirmation and create plaintext in the directory that pathname resolves to later. The resulting audience depends on the destination's sharing configuration.

**Validation limits**

- No live provider or recipient ACL was tested. The observed code establishes destination redirection; actual disclosure requires a suitable destination and sharing configuration.

**Suggested fix**

Bind the write to the directory the user selected. Acquire and verify a directory handle when the panel returns, classify that directory, and use descriptor-relative staging and publication. If the selected directory moves or changes before confirmation, require a fresh selection.

**Regression tests from the checkpoint**

- Replace a selected directory while each confirmation is open. Verify cancellation before any plaintext is created in the substitute location.
- Verify that an unchanged destination still exports successfully, including the provider-specific confirmation.

#### Code evidence

**Classify the selected path** · `crates/vault-app/src/state/transfer.rs:134–139`

The picker returns a pathname. The app associates its current provider and vault session with that name.

```rust
if let Some(path) = task.await {
    let provider = export_provider(&path);
    this.update(cx, |s, cx| {
        if s.panel_session() == session {
            s.export_picked(path, provider, cx);
        }
```

**Retain the cloud export choice** · `crates/vault-app/src/state/transfer.rs:163–169`

The confirmation state stores a path, provider label and session. The underlying directory can change while this prompt is open.

```rust
self.sync.export_cloud = Some(CloudExport {
    path,
    provider,
    session: self.panel_session(),
});
self.sync.export_confirm = true;
cx.notify();
```

**Use the saved export path** · `crates/vault-app/src/state/transfer.rs:179–182`

Confirmation verifies the vault session. It passes the same path string to the writer without checking its directory identity.

```rust
match pending {
    Some(p) if p.session == self.panel_session() && self.main_active() => {
        self.export_csv_to(&p.path, cx)
    }
```

**Serialize the unlocked vault** · `crates/vault-app/src/state/transfer.rs:228–232`

The file writer receives the plaintext CSV for all live items.

```rust
let count = vault.items().count();
let bytes = export_csv(vault);
// Before the temp exists, so a crash mid-write is swept at the next start (I-20).
self.remember_plain_dir(path);
match write_private(path, &bytes.0) {
```

**Create the staging file** · `crates/vault-app/src/state/transfer.rs:74–79`

Exclusive creation and the owner-only file mode apply to the temporary file in whichever parent directory this path now resolves to.

```rust
let tmp_path = plain_temps::temp_path(dir, plain_temps::EXPORT_PREFIX);
let mut file = OpenOptions::new()
    .write(true)
    .create_new(true)
    .mode(0o600)
    .open(&tmp_path)?;
```

**Publish at the resolved path** · `crates/vault-app/src/state/transfer.rs:89–91`

The final rename resolves the directory again. An existing regular file at that destination can be replaced.

```rust
written?;
std::fs::rename(tmp.path(), path)?;
tmp.published();
```

**Confirm the decrypted attachment destination** · `crates/vault-app/src/state/attachments.rs:686–695`

The attachment confirmation verifies the session and selected item before passing the stored pathname to a background save.

```rust
if self.lock_gen != request.lock_gen
    || self.epoch != request.epoch
    || self.selection != Some(request.item)
{
    cx.notify();
    return;
}
// Before the temp exists, so a crash mid-write is swept at the next start (I-20).
self.remember_plain_dir(&request.path);
self.start_read(request.id, ReadPurpose::Save(request.path), cx);
```

**Stage the decrypted attachment** · `crates/vault-app/src/state/attachments.rs:1160–1165`

This writer likewise creates a sibling temporary file through the mutable directory path and publishes it at lines 1187–1189.

```rust
let tmp_path = crate::plain_temps::temp_path(dir, crate::plain_temps::SAVE_PREFIX);
let mut file = std::fs::OpenOptions::new()
    .write(true)
    .create_new(true)
    .mode(0o600)
    .open(&tmp_path)?;
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/attachments.rs:1187–1189`

<a id="finding-62"></a>

### Finding 62. A pending Touch ID unlock can open the vault after Vault requires the new master password

**High severity** · **High confidence** · Authentication (CWE-287, CWE-367)  
Rule `stale-biometric-authorization` · Source entries R17.1

An already-enrolled person can regain access to the full vault without the new master password if the desktop processes an authenticated password change while biometric unlock is in flight.

**Root cause**

A normal password change preserves the enclave slot. Sync reports a password change after authenticating the merged header. The desktop can process it while a biometric task is pending. The handler sets the password requirement, but a locked UI does not invalidate the in-flight task. Its completion accepts the existing generation and successful slot unlock without consulting that requirement.

**Assessment**

- Severity — The additional factor explicitly required after a remote password change can be bypassed for the entire vault. A working local biometric enrollment and overlapping events are required.
- Confidence — The event, fresh-task predicate and unlocked state transition are explicit in source. The hardware interaction and frequency of the overlap were not measured.

**Validation limits**

- Requires an enrolled biometric accepted by the OS, a supported signed build, and a password change that retains the slot. Key rotation or loss of enrollment prevents this route.

**Suggested fix**

Before publishing biometric success, apply any queued password change and check the current password requirement for this vault. Invalidate outstanding biometric results when this requirement takes effect.

**Regression tests from the checkpoint**

- Deliver an authenticated password change while a biometric task is pending. A successful biometric result must leave the vault locked until a password unlock.

#### Code evidence

**Authenticated password-slot change** · `crates/vault-sync/src/synced/reconcile.rs:752–756`

A verified conflict merge emits the event as soon as it adopts changed password slots.

```rust
// Reported at adoption, ahead of the copy's own event (which may be deferred to a
// retry): the adoption happens once, in memory, whatever the save does.
if report.header_updated && PasswordSlots::of(ours.header()) != password_before {
    self.note_password_changed_elsewhere();
}
```

**Policy at prompt entry** · `crates/vault-app/src/state/touch_id.rs:499–506`

A new biometric request checks the current policy.

```rust
pub fn touch_unlock(&mut self, cx: &mut Context<Self>) {
    // A newer-version vault: the unlock card has no Touch ID button (05 §2.2).
    if self.busy.is_some()
        || !self.locked
        || self.unlock_blocked.is_some()
        || self.touch_policy().is_err()
    {
        return;
```

**Policy transition while locked** · `crates/vault-app/src/state/sync.rs:735–744`

An already-locked UI records the password requirement without calling lock again.

```rust
SyncEvent::PasswordChangedElsewhere => {
    if !self.locked {
        self.lock(cx);
        // After the lock, which clears the session's toasts: the merge's
        // "updated" toast means nothing on the unlock screen.
        if !self.danger_toast_showing() {
            self.toast = None;
        }
    }
    self.require_password_unlock();
```

**Callback freshness predicate** · `crates/vault-app/src/state.rs:1542–1548`

Freshness includes the vault and lock generations, which an already-locked password-change event leaves intact.

```rust
let outcome = if epoch != this.epoch {
    Outcome::Closed
} else if lock_gen != this.lock_gen {
    Outcome::Locked
} else {
    Outcome::Fresh
};
```

**Successful biometric callback** · `crates/vault-app/src/state/touch_id.rs:535–540`

This branch publishes the session without a final policy check.

```rust
match (outcome, unlocked) {
    (Outcome::Fresh, true) => {
        this.vault = Some(vault);
        this.claim_local(session, false);
        this.unlocked_cx(cx);
        this.end_unlock_toasts();
```

<a id="finding-64"></a>

### Finding 64. A vault switch can lose the password requirement from an attachment worker’s final save

**High severity** · **High confidence** · Authentication (CWE-362)  
Rule `lost-vault-reauthentication-event` · Source entries R17.3

An attachment worker can finish saving a closing vault after the app has discarded its sync-event receiver. If that save adopts a changed master password, the local requirement to enter it can be lost when the vault reopens.

**Root cause**

Switching vaults drains the old receiver once and releases it. A worker that owns the old vault can subsequently perform a dirty save while returning the closed session. The save reconciles the primary, and sync sends notification of an adopted password change only to current subscribers. The closed worker does not persist that security decision for the old vault.

**Assessment**

- Severity — An existing biometric enrollment can continue to grant access to all current credentials despite a required password change. The effect requires a concurrent vault switch, a final dirty save and a valid unchanged biometric slot.
- Confidence — The close ordering, worker-owned handle, final save and event-only notification are explicit. The overlap and biometric interaction were not exercised at runtime.

**Validation limits**

- Requires an enabled biometric enrollment, an authenticated, same-key password change and a dirty worker-owned session at close. An actual key rotation removes the old slot.

**Suggested fix**

Have the final save return security-relevant outcomes bound to the old vault's verified identity. Persist any password requirement before releasing that vault, including after a switch, and reconcile the authenticated credential state before admitting a biometric session.

**Regression tests from the checkpoint**

- Switch away while a dirty attachment worker owns the vault. When its final save adopts a password change, reopening the original vault must require the new password.

#### Code evidence

**Old subscription is drained** · `crates/vault-app/src/state.rs:1754–1757`

Closing the old vault handles password changes already in its receiver.

```rust
self.lock(cx);
// While `vault_id` and `local` still name this vault: its save may have adopted a
// password change (scan 2026-12-04 A).
self.handle_queued_password_change(cx);
```

**Receiver is released** · `crates/vault-app/src/state.rs:1762–1764`

The app no longer holds the old subscription, although an attachment task can still own the old vault.

```rust
self.vault = None;
self.sync_events = None;
self.sync = SyncUi::default();
```

**Worker-owned vault is saved** · `crates/vault-app/src/state/attachments.rs:492–499`

The final save runs even when the outcome is Closed and is followed by locking the old vault.

```rust
let saved = vault.is_dirty().then(|| vault.save());
let save_error = match outcome {
    Outcome::Locked => saved.and_then(|r| self.record_save(r)),
    _ => saved.and_then(Result::err).map(super::error_text),
};
// Dropping after a vault switch zeroizes the keys.
let lock = super::lock_vault(&mut vault);
self.report_lock(save_error.as_deref(), &lock);
```

**Final save reads peer state** · `crates/vault-sync/src/synced.rs:818–821`

A dirty save reconciles the external primary before publishing.

```rust
if self.dirty {
    self.primary_seen = None;
    self.reconcile_primary()?;
}
```

**Reauthentication is event-based** · `crates/vault-sync/src/synced/reconcile.rs:431–433`

This is the notification that normally causes the desktop to persist the per-vault password requirement.

```rust
fn note_password_changed_elsewhere(&self) {
    tracing::info!("adopted a header whose master password was changed on another device");
    self.emit(SyncEvent::PasswordChangedElsewhere);
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/attachments.rs:492–501`
- `crates/vault-app/src/state.rs:1757–1764`

<a id="finding-72"></a>

### Finding 72. Two-Mac QA can execute commands from the paired Mac on the controller

**High severity** · **High confidence** · Unvalidated shell expression evaluation (CWE-95)  
Rule `unvalidated-shell-arithmetic` · Source entries R22.1

During preflight, Mac A evaluates the clock response from Mac B as a Bash arithmetic expression. A compromised QA account on B can cause commands to run with the operator’s permissions on A.

**Root cause**

The controller performs the skew calculation before checking whether the timestamp from its peer is a valid, bounded decimal integer.

**Assessment**

- Severity — The configured peer already runs the test on B. The additional authority is local command execution as the operator on a separate machine. This requires control of the paired account or its command output and a QA run.
- Confidence — The SSH return path, direct arithmetic evaluation and order of the later numeric check are explicit in the script. Validation was static.

**Validation limits**

- No command or QA scenario was executed to reproduce the issue. No production deployment, credential access, or administrator access was established.

**Suggested fix**

Before doing arithmetic, require a nonempty ASCII decimal timestamp of bounded length and range, and convert it explicitly in base 10. Abort preflight on an invalid reply.

**Regression tests from the checkpoint**

- Check valid decimal timestamps with and without leading zeroes, along with empty, overlong and nonnumeric replies. Invalid replies should exit before skew calculation.

#### Code evidence

**Two-Mac runs start with preflight** · `scripts/two-mac/run.sh:863–866`

A normal QA run performs the clock check before starting its selected scenarios.

```bash
new_runid
new_pw
log "two-mac sync scenarios, run $RUNID (test password generated for this run only)"
preflight
```

**The transport receives output from Mac B** · `scripts/two-mac/run.sh:60–63` · selected lines

This branch selects the paired-host transport. Its result crosses into the controller's clock check.

```bash
elif [ -n "$CTL_DIR" ]; then
```

**Remote text enters local arithmetic** · `scripts/two-mac/run.sh:721–724` · selected lines

This checks the computed skew. The peer-provided timestamp needs decimal format and range validation before the calculation.

```bash
[ "$skew" -le "$CLOCK_SKEW_MAX" ] || die "clocks differ by ${skew}s"
```

<a id="finding-77"></a>

### Finding 77. Backup recovery can write newer passwords under a retired vault key

**High severity** · **High confidence** · Cryptographic key lifecycle management (CWE-320)  
Rule `improper-cryptographic-key-management` · Source entries R27.1

After a vault-key rotation that preserves the master password, unlock-screen recovery can copy passwords from a newer local backup into a replayed pre-rotation primary. Someone who retained only the old vault key and can read the synchronized result can then decrypt those passwords.

**Root cause**

The unlock screen offers local backups after a failed password attempt. Recovery authenticates the selected backup and opens the primary separately. When their keys differ, the restore treats the backup as the older generation and copies its items into the primary. It never checks that the destination key epoch is at least as recent as the source. Normal serialization then encrypts the restored items with the primary's key.

**Assessment**

- Severity — A holder of the retired vault key can decrypt credentials created after rotation if the recovered package reaches them. The owner must complete a particular recovery flow, and the attacker needs access to its encrypted output.
- Confidence — The recovery route, key selection, item copying and encryption are explicit in source. Reachability depends on a valid newer backup and an older primary that opens during recovery.

**Validation limits**

- Reviewed in the changing local working tree. No native recovery flow or synchronization provider was run.

**Suggested fix**

Before copying credential fields between different keys, compare the authenticated source and destination epochs. Refuse an older or unverified destination. In recovery, preserve the newer backup's key or re-encrypt under a newly established key.

**Regression tests from the checkpoint**

- Recover a later-epoch backup against an earlier-epoch primary using the same master password and verify that the retired key cannot decrypt any restored field.
- Verify that restoring an older backup into an authenticated newer primary still retains the newer key.

#### Code evidence

**Local backup selection** · `crates/vault-app/src/state/unlock_restore.rs:77–83`

A previously unclaimed session selects the owner's local backups, allowing recovery to select a post-rotation backup while a pre-rotation file occupies the sync path.

```rust
/// The backups root the flow uses: the claimed session's, else the owner's.
fn unlock_restore_root(&self) -> Option<PathBuf> {
    if self.local.is_some() {
        self.session_backups_root()
    } else {
        self.backups_root_for(false)
    }
```

**Recovery mode** · `crates/vault-app/src/state/unlock_restore.rs:229–234`

After the user's confirmation, the app requests recovery with the selected backup and password.

```rust
        &task_backup,
        &password,
        RestoreMode::ReplaceUnopenable,
    );
    (vault, result)
},
```

**Backup authentication** · `crates/vault-sync/src/synced.rs:1447–1454`

Vault ID and password authentication establish which backup opened. They do not establish which of two different vault keys is newer.

```rust
let locked = LockedVault::parse(&bytes)?;
let (expected, found) = (self.locked.vault_id(), locked.vault_id());
if found != expected {
    return Err(SyncError::ForeignVault { expected, found });
}
let mut vault = locked.unlock(password)?;
vault.set_device_id(self.device_id);
self.restore_backup(
```

**Readable primary** · `crates/vault-sync/src/synced/restore.rs:246–250`

A successful password unlock of the primary continues to the in-place restore at line 273. A key-only rotation can leave both generations readable with that password.

```rust
if self.unlocked.is_none() {
    // Restoring from locked: open the current vault first, with the given password.
    match self.unlock(password) {
        Ok(()) => {}
        // The current vault is readable but this password does not open it: it is
```

**Choice of destination key** · `crates/vault-sync/src/synced/restore.rs:336–345`

Any difference between the two key-derived tags selects the cross-key import. The code applies the newer backup to the old primary without comparing their authenticated key epochs.

```rust
let other_key = current.local_state_tag() != backup.local_state_tag();
let source = if other_key {
    RestoreSource::OtherKey
} else {
    RestoreSource::SameKey
};
let now = wall_ms();
let report = current
    .restore_content_from(&backup, source, now)
    .map_err(restore_error)?;
```

**Restored item contents** · `crates/vault-core/src/vault/restore.rs:379–384`

The backup's item is cloned into the destination, including credential fields.

```rust
) -> Item {
    let mut item = b.clone();
    item.device_id = device_id;
    item.modified_at = t;
    item.deleted_at = b.deleted_at.map(|_| t);
    item.created_at = merge::merge_created_at(ours.and_then(|c| c.created_at), b.created_at);
```

**Write restored contents** · `crates/vault-sync/src/synced/restore.rs:355–357`

The normal save writes the restored items into the current package.

```rust
self.dirty = true;
let saved = match self.save_with_lock_held() {
    Ok(()) => true,
```

**Encryption key for restored items** · `crates/vault-core/src/vault.rs:2529–2534`

Serialization encrypts each restored item with the destination vault's item key, making new credential values readable with the retired vault key.

```rust
for (id, item) in &self.items {
    let plain = format::encode_item_plain(item);
    let nonce = crypto::random_nonce();
    let aad = item_aad(version, vault_id, *id, item.modified_at);
    let ct = crypto::seal(&self.keys.item_key, &nonce, &aad, &plain);
    let extras = self.record_extras.get(id).cloned().unwrap_or_default();
```

<a id="finding-81"></a>

### Finding 81. Saving a decrypted attachment can give another macOS account read access

**High severity** · **High confidence** · Incorrect default permissions (CWE-276)  
Rule `inherited-file-permissions` · Source entries R32.1

Desktop Save Copy and CLI attachment retrieval create plaintext files with mode `0600`. In a directory configured to pass an effective read ACL to new files, the named account can read the attachment. Both paths use the newly created file without clearing or checking that ACL.

**Root cause**

Save Copy creates its temporary file inside the selected directory, writes the decrypted stream, and publishes by renaming that inode. The CLI uses the same mode-only assumption in its private-file helper and writes directly to the new inode. A file-inheritable access grant survives both forms of publication.

**Assessment**

- Severity — An account with directory traversal and an inherited read grant can obtain the complete saved document, including recovery codes when such a document is saved. The user must choose a directory with that specific configuration.
- Confidence — Both paths directly create and write the destination inode. The local macOS chmod(1) manual describes file-inheritable grants and separate ACL removal. No real directory permissions were exercised.

**Validation limits**

- The result requires an ACL-capable destination, an effective file-inheritable read grant, and directory traversal for the other principal. The source review did not establish any particular user's configuration.

**Suggested fix**

Before writing plaintext, establish owner-only effective access on the open file descriptor, including its macOS ACL. Fail closed if that access cannot be established. Share the private output routine across desktop and CLI.

**Regression tests from the checkpoint**

- Check effective access for another principal during and after a desktop attachment save and CLI retrieval in a directory with a file-inheritable read grant.
- Verify both operations still succeed in an ordinary private destination.

#### Code evidence

**Desktop dispatches the decrypted reader** · `crates/vault-app/src/state/attachments.rs:972`

The selected destination and the plaintext attachment reader reach the disk writer.

```rust
ReadPurpose::Save(path) => match write_plain(&mut *reader, &path, cancel) {
```

**Desktop creates a file in the chosen directory** · `crates/vault-app/src/state/attachments.rs:1160–1165`

Exclusive creation sets the traditional mode. The writer has no effective-access check on that descriptor before copying data.

```rust
let tmp_path = crate::plain_temps::temp_path(dir, crate::plain_temps::SAVE_PREFIX);
let mut file = std::fs::OpenOptions::new()
    .write(true)
    .create_new(true)
    .mode(0o600)
    .open(&tmp_path)?;
```

**Desktop stores decrypted bytes** · `crates/vault-app/src/state/attachments.rs:1175–1179`

Each successful read immediately makes plaintext available through the new inode.

```rust
let n = reader.read(&mut buf)?;
if n == 0 {
    break;
}
file.write_all(&buf[..n])?;
```

**The saved copy retains the temporary inode** · `crates/vault-app/src/state/attachments.rs:1186–1190`

Renaming the completed file preserves its inherited access entries.

```rust
drop(file);
if result? {
    std::fs::rename(tmp.path(), path)?;
    tmp.published();
    Ok(true)
```

**CLI passes the decrypted stream to its output helper** · `crates/vault-cli/src/main.rs:857–858`

The attachment retrieval command selects the destination for a decrypted stream.

```rust
let mut reader = sv.open_attachment(item, id).map_err(sync_err)?;
write_new_private(out, &mut reader)
```

**CLI requests owner read and write mode** · `crates/vault-cli/src/main.rs:267–274`

The CLI private-file helper also relies entirely on the POSIX mode.

```rust
/// Create a new file readable only by the owner; fails if it already exists.
fn create_private(path: &Path) -> Result<fs::File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .with_context(|| format!("creating {}", path.display()))
```

**CLI writes the selected attachment** · `crates/vault-cli/src/main.rs:864–869`

The copy begins directly after creation, with no ACL inspection.

```rust
fn write_new_private(out: &Path, reader: &mut impl std::io::Read) -> Result<()> {
    let mut f = create_private(out)?;
    let result = std::io::copy(reader, &mut f)
        .map(drop)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("writing {}", out.display()));
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/attachments.rs:1161–1165`
- `crates/vault-cli/src/main.rs:268–274`

<a id="severity-medium"></a>

## Medium severity (55)

<a id="finding-1"></a>

### Finding 1. Imported credentials can become formulas in a vault export

**Medium severity** · **High confidence** · Spreadsheet formula handling (CWE-1236)  
Rule `vault.csv.secret-formulas` · Source entries R01.1, R02.1, R03.2, R04.2

A person who supplies an imported item can place a formula in its password or TOTP field. When the user later opens a vault export in a spreadsheet that evaluates formulas, that cell is evaluated in a sheet containing other exported credentials.

**Root cause**

The CSV importer stores secret columns verbatim. The exporter writes each live item using a different rule for password and TOTP than for the other columns. Both clients use this exporter.

**Assessment**

- Severity — A supplier can introduce an active cell into an export that also contains other credentials. Impact depends on the user opening it in a spreadsheet and on that application’s formula and external-content policies.
- Confidence — The CSV importer preserves the value, the shared exporter explicitly exempts both secret columns from formula neutralization, and both clients write that output.

**Validation limits**

- No spreadsheet was run. Cross-cell disclosure or transmission depends on the recipient spreadsheet and its policies. Merely storing or reimporting the CSV does not evaluate formulas.

**Suggested fix**

Keep the exact-value migration export and label its spreadsheet behavior. Provide a spreadsheet-safe export that explicitly types every cell as text or neutralizes every column.

**Regression tests from the checkpoint**

- Check that formula-like values in each of the six columns are handled as literal text in the spreadsheet-safe export, while the migration format preserves each secret exactly.

#### Code evidence

**CSV secret values are retained** · `crates/vault-core/src/import.rs:574–580`

A source file supplies the password or TOTP value retained in the imported item.

```rust
for (name, kind, col) in &parts {
    let cell = col.and_then(|c| rec.get(c)).unwrap_or("");
    let value = if crate::export::is_secret_kind(*kind) {
        cell
    } else {
        strip_formula_guard(cell)
    };
```

**1Password secret fields** · `crates/vault-core/src/import.rs:844–846`

A 1PUX section can also supply a password or TOTP value.

```rust
let (name, kind, val) = match key.as_str() {
    "concealed" => (name.to_owned(), FieldKind::Password, text(v)),
    "totp" => (name.to_owned(), FieldKind::Totp, text(v)),
```

**Secret columns bypass the guard** · `crates/vault-core/src/export.rs:83–91`

The exporter gathers every live item and copies secret values into the CSV unchanged.

```rust
for item in vault.items() {
    let cell = |name: &str, kind: FieldKind| {
        let v = value(item, name, kind);
        if is_secret_kind(kind) {
            Zeroizing::new(v.to_owned())
        } else {
            neutralise(v)
        }
    };
```

**Password and TOTP columns** · `crates/vault-core/src/export.rs:92–101`

Both secret values enter the row alongside four guarded fields.

```rust
let cells = [
    neutralise(item.title.as_str()),
    cell("username", FieldKind::Email),
    cell("password", FieldKind::Password),
    cell("url", FieldKind::Url),
    cell("notes", FieldKind::Notes),
    cell("totp", FieldKind::Totp),
];
w.write_record(cells.iter().map(|c| c.as_str()))
    .expect("write to Vec");
```

**Desktop export** · `crates/vault-app/src/state/transfer.rs:228–232`

The desktop writes the shared exporter’s bytes to the chosen path.

```rust
let count = vault.items().count();
let bytes = export_csv(vault);
// Before the temp exists, so a crash mid-write is swept at the next start (I-20).
self.remember_plain_dir(path);
match write_private(path, &bytes.0) {
```

**CLI export** · `crates/vault-cli/src/main.rs:1286–1289`

The command-line export uses the same rows.

```rust
let sv = open_cli(&cli)?;
let vault = sv.vault().context("vault is locked")?;
let export = export_csv(vault);
write_export(out, &export.0, *force)?;
```

#### Additional excerpts from contributing reviews

**Secret field input** · `crates/vault-core/src/import.rs:575–580`

An imported secret field retains its original contents.

```rust
let cell = col.and_then(|c| rec.get(c)).unwrap_or("");
let value = if crate::export::is_secret_kind(*kind) {
    cell
} else {
    strip_formula_guard(cell)
};
```

Source entry R02.1.

**Secret cells bypass text quoting** · `crates/vault-core/src/export.rs:84–90`

The secret-field branch emits the string with its original leading characters.

```rust
let cell = |name: &str, kind: FieldKind| {
    let v = value(item, name, kind);
    if is_secret_kind(kind) {
        Zeroizing::new(v.to_owned())
    } else {
        neutralise(v)
    }
```

Source entry R02.1.

**Credential columns** · `crates/vault-core/src/export.rs:94–101`

The exported fields include password and TOTP alongside other vault contents.

```rust
    cell("username", FieldKind::Email),
    cell("password", FieldKind::Password),
    cell("url", FieldKind::Url),
    cell("notes", FieldKind::Notes),
    cell("totp", FieldKind::Totp),
];
w.write_record(cells.iter().map(|c| c.as_str()))
    .expect("write to Vec");
```

Source entry R03.2.

**Imported credential text** · `crates/vault-core/src/import.rs:575–584`

A supplied secret field passes into field construction without a formula guard.

```rust
let cell = col.and_then(|c| rec.get(c)).unwrap_or("");
let value = if crate::export::is_secret_kind(*kind) {
    cell
} else {
    strip_formula_guard(cell)
};
if !value.is_empty() {
    let kind = mask_secret(*kind, name, value);
    budget.charge_field(name, value, None, item.fields.len())?;
    item.fields.push(Field::new(
```

Source entry R03.2.

**Export consent** · `crates/vault-app/src/screens/settings.rs:41–44`

The warning covers plaintext disclosure and export coverage.

```rust
pub const EXPORT_WARNING: &str = "The CSV file contains every password in plain text. \
     Anyone who can read the file can read your passwords. The file holds titles, \
     usernames, passwords, one-time-code secrets, URLs and notes only: other fields, tags, \
     history, attachments and Recently Deleted are not exported.";
```

Source entry R03.2.

**CSV emission** · `crates/vault-core/src/export.rs:95–101`

The writer handles CSV syntax and emits the password and TOTP columns without a literal-text type.

```rust
    cell("password", FieldKind::Password),
    cell("url", FieldKind::Url),
    cell("notes", FieldKind::Notes),
    cell("totp", FieldKind::Totp),
];
w.write_record(cells.iter().map(|c| c.as_str()))
    .expect("write to Vec");
```

Source entry R04.2.

**Other locations cited by the checkpoint**

- `crates/vault-core/src/export.rs:84–100`
- `crates/vault-core/src/import.rs:575–587`
- `crates/vault-cli/src/main.rs:1282–1289`

<a id="finding-2"></a>

### Finding 2. Older vault formats can accept a selectively rolled-back item

**Medium severity** · **High confidence** · Incomplete record-to-snapshot binding (CWE-345)  
Rule `vault.legacy.record-binding` · Source entries R01.2, R02.9, R03.3, R04.4

In vault formats 1–3, a storage writer who has two genuine snapshots with different contents for the same item and modification timestamp can cause one revision to be accepted in the other snapshot. Other items can remain current.

**Root cause**

Each item authenticates under its own metadata. The manifest checks each ID and timestamp, but legacy entries carry no ciphertext digest. The desktop upgrades only after accepting the legacy snapshot.

**Assessment**

- Severity — A sync writer can change the version of an individual item without the master password. The affected formats and requirement for two genuine records with the same identity and timestamp constrain the change.
- Confidence — The record tag and manifest authenticate under the same vault key. The ciphertext digest enters the manifest comparison only from version 4. The repository’s compatibility test explicitly expects a different item revision to open in version 3.

**Validation limits**

- The current format checks the ciphertext digest. Arbitrary record fabrication or recovery of plaintext was not established. The prior review documents this compatibility limitation.

**Suggested fix**

Migrate legacy vaults from a trusted copy. Require migration before writable synchronization, and make the weaker integrity guarantee visible when users first open an older file.

**Regression tests from the checkpoint**

- Verify that legacy data cannot enter a current synced vault until the user completes the trusted migration flow.

**Additional source-review check**

Keep the existing cross-version tests for records with equal IDs and timestamps.

#### Code evidence

**Item authentication** · `crates/vault-core/src/vault.rs:455–458`

A stored item is authenticated with its vault, ID and modification time.

```rust
for rec in &self.file.items {
    let aad = item_aad(version, vault_id, rec.id, rec.modified_at);
    let plain =
        crypto::open(&keys.item_key, &rec.nonce, &aad, &rec.ct).ok_or_else(|| {
```

**Version-gated record binding** · `crates/vault-core/src/format.rs:281–287`

Earlier versions produce no ciphertext digest for comparison with the manifest.

```rust
    ct: &[u8],
) -> Option<[u8; DIGEST_LEN]> {
    (format_version >= RECORD_HASH_VERSION).then(|| {
        let mut hasher = Sha256::new();
        hasher.update(nonce);
        hasher.update(ct);
        hasher.finalize().into()
```

**Manifest identity comparison** · `crates/vault-core/src/vault.rs:484–492`

An independently valid record can match both legacy identity fields.

```rust
let expected = format::decode_manifest_for(version, &plain)?;
pairs.sort_unstable();
if expected.len() != pairs.len()
    || expected
        .iter()
        .zip(&pairs)
        .any(|(e, p)| (e.id, e.modified_at) != (p.0, p.1))
{
    return Err(VaultError::Tampered(TamperKind::Manifest));
```

**Desktop migration follows unlock** · `crates/vault-app/src/state.rs:1386–1392`

An upgrade can preserve content already accepted by the legacy reader.

```rust
// A file below the current format moves to it now: it needs the password
// (only a password unlock has it; a Touch ID unlock never upgrades).
let upgraded = match result {
    Ok(()) => {
        let unenroll = check.may_unenroll(session);
        upgrade_format(&mut vault, &password, &*bio, unenroll, device_id, hooks)
    }
```

#### Additional excerpts from contributing reviews

**Fields bound to each encrypted item** · `crates/vault-core/src/format.rs:195–200`

Item identity and timestamp authenticators can be common to divergent genuine versions.

```rust
let mut aad = Vec::with_capacity(16 + 16 + 8 + 2);
aad.extend_from_slice(vault_id.as_bytes());
aad.extend_from_slice(item_id.as_bytes());
aad.extend_from_slice(&modified_at.to_be_bytes());
aad.extend_from_slice(&format_version.to_be_bytes());
aad
```

Source entry R02.9.

**Record digest is version-gated** · `crates/vault-core/src/format.rs:283–288`

Earlier vault formats do not put a hash of the ciphertext into the manifest.

```rust
(format_version >= RECORD_HASH_VERSION).then(|| {
    let mut hasher = Sha256::new();
    hasher.update(nonce);
    hasher.update(ct);
    hasher.finalize().into()
})
```

Source entry R02.9.

**Manifest checks the optional record hash** · `crates/vault-core/src/vault.rs:501–506`

In legacy files the comparison cannot distinguish the two genuine records.

```rust
if expected
    .iter()
    .zip(&pairs)
    .any(|(e, p)| e.record_hash != p.2)
{
    return Err(VaultError::Tampered(TamperKind::Manifest));
```

Source entry R02.9.

**Version-gated record identity** · `crates/vault-core/src/format.rs:282–288`

Only the current record-hash format produces the content digest.

```rust
) -> Option<[u8; DIGEST_LEN]> {
    (format_version >= RECORD_HASH_VERSION).then(|| {
        let mut hasher = Sha256::new();
        hasher.update(nonce);
        hasher.update(ct);
        hasher.finalize().into()
    })
```

Source entry R03.3.

**Manifest membership** · `crates/vault-core/src/vault.rs:484–493`

An item satisfies the base comparison by matching the identifier and modification stamp.

```rust
let expected = format::decode_manifest_for(version, &plain)?;
pairs.sort_unstable();
if expected.len() != pairs.len()
    || expected
        .iter()
        .zip(&pairs)
        .any(|(e, p)| (e.id, e.modified_at) != (p.0, p.1))
{
    return Err(VaultError::Tampered(TamperKind::Manifest));
}
```

Source entry R03.3.

**Migration** · `crates/vault-core/src/vault.rs:1689–1696`

The upgrade enters the current format after rewrapping the key, without an external record baseline.

```rust
for slot in self.header.slots.iter_mut().filter_map(Slot::as_key_mut) {
    let nonce = crypto::random_nonce();
    let aad = slot_aad(FORMAT_VERSION, vault_id, slot.id, &slot.kind);
    slot.wrapped_key = crypto::wrap_key(&kek, &nonce, &aad, &self.keys.vault_key);
    slot.nonce = nonce;
}
self.enter_version(FORMAT_VERSION);
self.bump_slots_stamp(now);
```

Source entry R03.3.

**Manifest comparison input** · `crates/vault-core/src/vault.rs:463–467`

The record is decoded into an item while its legacy identity tuple receives an absent digest.

```rust
let item = format::decode_item_plain(&plain, rec.id, rec.modified_at, version)?;
// `None` below version 4, where no entry carries a hash.
let hash = format::record_hash(version, &rec.nonce, &rec.ct);
pairs.push((rec.id, rec.modified_at, hash));
items.insert(rec.id, item);
```

Source entry R04.4.

**Other locations cited by the checkpoint**

- `crates/vault-core/src/vault.rs:484–505`
- `crates/vault-core/src/vault.rs:463–466`
- `crates/vault-core/src/format.rs:278–288`
- `crates/vault-app/src/state.rs:1387–1391`
- `crates/vault-cli/src/main.rs:594–600`

<a id="finding-3"></a>

### Finding 3. Conflict cleanup can discard the recoverable copy of an attachment

**Medium severity** · **High confidence** · Insufficient verification before destructive cleanup (CWE-754)  
Rule `vault.sync.attachment-recovery` · Source entries R01.3, R02.7, R04.5

When a provider creates a genuine conflict package, sync can delete its readable attachment even though the primary package contains only a corrupt entry for that attachment. A writer to the synced package can create that condition without the vault key.

**Root cause**

The merge authenticates the conflict vault and identifies needed attachments. An existing path satisfies both the copy check and the cleanup check. Only a source that is actually copied receives a cryptographic integrity check.

**Assessment**

- Severity — Recovery of an individual attachment can be lost when an authentic conflict package is cleaned up. The issue requires a corresponding invalid destination entry and a genuine recoverable source.
- Confidence — The copy path skips an existing destination before authenticating it. The discard gate uses the same existence criterion, then the package sweep unlinks recognized regular attachment files.

**Validation limits**

- Generic copies take the keep path. Another intact device or provider backup may still permit recovery. Propagation of deletion was not tested.

**Suggested fix**

Authenticate the destination against the merged reference before discarding the source. Keep the conflict package available for recovery whenever the destination cannot be verified.

**Regression tests from the checkpoint**

- Verify that a genuine conflict attachment survives cleanup when its primary counterpart is corrupt, a non-file, or an unverifiable placeholder.

**Additional source-review check**

Permit cleanup after the surviving attachment authenticates and is durable.

#### Code evidence

**References from authenticated packages** · `crates/vault-sync/src/synced/reconcile.rs:600–610`

A successfully opened conflict package contributes its referenced attachments to the copy decision.

```rust
let Some((opened, merged)) = self.open_conflict(path, &inner, kind) else {
    return;
};
// Blobs first, so a merged reference never reaches disk ahead of its blob. On failure
// the package stays where it is and is retried on its next event or unlock. Only
// blobs that the opened (authenticated) copy or ours reference.
let wanted = match &self.unlocked {
    Some(ours) => wanted_blobs(&[ours, &opened]),
    None => wanted_blobs(&[&opened]),
};
match self.copy_missing_blobs(path, &wanted) {
```

**Existing destination is skipped** · `crates/vault-sync/src/synced/attachments.rs:338–343`

Any destination entry bypasses the authentication that runs while copying a missing blob.

```rust
let expected = sealed_len(r);
let src = src_dir.join(attachment::blob_file_name(id));
let dst = attachments::blob_path(&self.path, id);
if fs::symlink_metadata(&dst).is_ok() || self.hooks.is_evicted(&dst) {
    continue;
}
```

**Recovery checks for presence** · `crates/vault-sync/src/synced/reconcile.rs:843–849`

The cleanup guard counts a local entry or eviction placeholder as a recovered blob.

```rust
theirs
    .attachment_ids()
    .filter(|id| merged.contains(id))
    .find(|&id| {
        let local = attachments::blob_path(&self.path, id);
        fs::symlink_metadata(&local).is_err() && !self.hooks.is_evicted(&local)
    })
```

**Provider conflict package is discarded** · `crates/vault-sync/src/synced/reconcile.rs:646–650`

Once the presence test succeeds, sync proceeds to remove the source package.

```rust
    return;
}
// Steps 4-5: every blob a merged item references is ours now; the rest are orphans.
let discarded = discard::discard_package(path, &merged);
self.after_discard(path, report, discarded);
```

**Attachment filenames eligible for cleanup** · `crates/vault-sync/src/discard.rs:390–393`

The sweep includes the source package’s genuine attachment file.

```rust
const ATTACHMENTS: Level = Level {
    ours: |n| parse_blob_name(n).is_some() || is_blob_tmp(n),
    sub: Some((QUARANTINE_DIR_NAME, &ORPHANED)),
};
```

#### Additional excerpts from contributing reviews

**Provider conflict is discarded** · `crates/vault-sync/src/synced/reconcile.rs:648–650`

The cleanup call can remove the package that held the valid blob.

```rust
// Steps 4-5: every blob a merged item references is ours now; the rest are orphans.
let discarded = discard::discard_package(path, &merged);
self.after_discard(path, report, discarded);
```

Source entry R02.7.

**Recognized blobs are eligible for removal** · `crates/vault-sync/src/discard.rs:390–397`

Attachment filenames are among the files the package sweep removes.

```rust
const ATTACHMENTS: Level = Level {
    ours: |n| parse_blob_name(n).is_some() || is_blob_tmp(n),
    sub: Some((QUARANTINE_DIR_NAME, &ORPHANED)),
};
const PACKAGE: Level = Level {
    ours: |n| n == package::LOCK_FILE_NAME || is_vault_tmp(n),
    sub: Some((package::ATTACHMENTS_DIR, &ATTACHMENTS)),
};
```

Source entry R02.7.

**Local copy skipped** · `crates/vault-sync/src/synced/attachments.rs:339–343`

Any existing local entry or reported placeholder suppresses copying and authenticating the corresponding sibling blob.

```rust
let src = src_dir.join(attachment::blob_file_name(id));
let dst = attachments::blob_path(&self.path, id);
if fs::symlink_metadata(&dst).is_ok() || self.hooks.is_evicted(&dst) {
    continue;
}
```

Source entry R04.5.

**Final survival check** · `crates/vault-sync/src/synced/reconcile.rs:845–849`

The final check uses presence again and never opens the retained blob.

```rust
.filter(|id| merged.contains(id))
.find(|&id| {
    let local = attachments::blob_path(&self.path, id);
    fs::symlink_metadata(&local).is_err() && !self.hooks.is_evicted(&local)
})
```

Source entry R04.5.

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/synced/reconcile.rs:840–849`
- `crates/vault-sync/src/synced/attachments.rs:336–342`
- `crates/vault-sync/src/synced/reconcile.rs:625–649`
- `crates/vault-sync/src/discard.rs:390–396`
- `crates/vault-sync/src/discard.rs:433–441`

<a id="finding-4"></a>

### Finding 4. The CLI can prune another vault key’s local recovery snapshots

**Medium severity** · **High confidence** · Backup namespace ownership (CWE-639)  
Rule `vault.cli.backup-ownership` · Source entries R01.4, R02.5, R03.8, R04.12

If a user opens and writes a separately keyed vault with the same public ID through the CLI, its backup retention can delete eligible snapshots of the owner’s vault from the Mac’s private backup directory.

**Root cause**

The CLI points every matching ID at the same local root. A snapshot from the current CLI session can qualify as an authenticated retention holder. An owner snapshot in the same bucket can then qualify for removal based on its plaintext freshness.

**Assessment**

- Severity — A supplied or historical same-ID vault needs a successful CLI unlock and an eligible retention pass. The impact is loss of local snapshot history outside the synced package.
- Confidence — The CLI sets the shared backup root before unlocking. The directory uses only the public vault ID. Retention authenticates the surviving snapshot under the active key and uses public metadata when deleting an older one. The desktop has a separate ownership check.

**Validation limits**

- The user must unlock the other vault, snapshots must satisfy retention timing and freshness checks, and both must use the same local backup root. Unsaved copies are excluded from this retention pass.

**Suggested fix**

Use the same authenticated ownership decision as the desktop before setting a CLI backup root. Isolate other keys and prevent their retention passes from pruning owner history.

**Regression tests from the checkpoint**

- Write CLI snapshots for two separately keyed vaults with the same ID and overlapping retention dates. Confirm that pruning one leaves all eligible owner recovery copies intact.

#### Code evidence

**Backup root set before authentication** · `crates/vault-cli/src/main.rs:733–736`

A package opened through the CLI selects the shared local recovery root.

```rust
fn open_synced(path: &Path, password: &SecretString) -> Result<SyncedVault> {
    let mut sv = SyncedVault::open(path, device_id()?, Arc::new(NoopHooks)).map_err(sync_err)?;
    sv.set_backups_dir(backups_root());
    sv.unlock(password).map_err(sync_err)?;
```

**Public ID selects the directory** · `crates/vault-sync/src/synced.rs:1131–1135`

The sync directory selection cannot distinguish separately keyed vaults with the same ID.

```rust
/// `<backups root>/<vault id>`, if a backups folder is set.
pub fn backups_vault_dir(&self) -> Option<PathBuf> {
    let id = self.locked.vault_id().to_string();
    self.backups_root.as_ref().map(|d| d.join(id))
}
```

**Current key validates the retention holder** · `crates/vault-sync/src/synced.rs:1038–1045`

The session’s key authenticates snapshots that can displace an older backup.

```rust
let key = self.unlocked.as_ref().map(UnlockedVault::export_vault_key);
let (vault_id, device) = (self.locked.vault_id(), self.device_id);
let authenticate = |bytes: &[u8]| {
    let k = key.as_ref()?;
    let l = LockedVault::parse(bytes).ok()?;
    (l.vault_id() == vault_id && l.unlock_with_key(k, device).is_ok())
        .then(|| Freshness::of(&l))
};
```

**Deletion candidate provides plaintext freshness** · `crates/vault-sync/src/backup.rs:655–660`

A matching ID and readable metadata suffice to extract the deletion candidate’s revision.

```rust
self.checks().freshness_reads += 1;
let fresh = crate::synced::read_package_entry_capped(&path)
    .ok()
    .and_then(|b| LockedVault::parse(&b).ok())
    .filter(|l| l.vault_id() == self.vault_id && FileStamp::of(&path) == Some(stamp))
    .map(|l| Freshness::of(&l));
```

**Retention removes an eligible snapshot** · `crates/vault-sync/src/backup.rs:983–991`

An eligible owner snapshot can be removed after comparison with the other vault’s holder.

```rust
let Some(loser) = expect.plain_freshness(snaps[i], &mut budget) else {
    continue;
};
if !held.iter().all(|(h, _)| not_older(h, &loser)) {
    tracing::debug!(path = %path.display(), "kept a snapshot whose bucket holder is older");
    continue;
}
match fs::remove_file(path) {
    Ok(()) => deleted += 1,
```

**Desktop isolates other keys** · `crates/vault-app/src/state/local_backups.rs:38–46`

The desktop chooses a separate recovery root for a foreign session.

```rust
pub(super) fn session_backups_root(&self) -> Option<PathBuf> {
    self.local?;
    self.backups_root_for(self.local_foreign())
}

/// The owner's backups root, or the separate one for another file's session.
pub(super) fn backups_root_for(&self, foreign: bool) -> Option<PathBuf> {
    let root = self.local_dir.as_ref()?.join(BACKUPS);
    Some(if foreign { root.join(FOREIGN) } else { root })
```

#### Additional excerpts from contributing reviews

**Candidate for deletion is parsed** · `crates/vault-sync/src/backup.rs:656–660`

The candidate backup is associated by its header UUID.

```rust
let fresh = crate::synced::read_package_entry_capped(&path)
    .ok()
    .and_then(|b| LockedVault::parse(&b).ok())
    .filter(|l| l.vault_id() == self.vault_id && FileStamp::of(&path) == Some(stamp))
    .map(|l| Freshness::of(&l));
```

Source entry R02.5.

**Authentication of replacement** · `crates/vault-sync/src/synced.rs:1038–1047`

A holder is checked with the current session’s key.

```rust
let key = self.unlocked.as_ref().map(UnlockedVault::export_vault_key);
let (vault_id, device) = (self.locked.vault_id(), self.device_id);
let authenticate = |bytes: &[u8]| {
    let k = key.as_ref()?;
    let l = LockedVault::parse(bytes).ok()?;
    (l.vault_id() == vault_id && l.unlock_with_key(k, device).is_ok())
        .then(|| Freshness::of(&l))
};
let auth: Option<backup::Authenticate<'_>> = key.is_some().then_some(&authenticate);
let expect = self.expect(auth);
```

Source entry R03.8.

**Backup folder selection** · `crates/vault-sync/src/synced.rs:1131–1134`

The public vault identifier alone selects the shared local subdirectory.

```rust
/// `<backups root>/<vault id>`, if a backups folder is set.
pub fn backups_vault_dir(&self) -> Option<PathBuf> {
    let id = self.locked.vault_id().to_string();
    self.backups_root.as_ref().map(|d| d.join(id))
```

Source entry R04.12.

**Deletion decision** · `crates/vault-sync/src/backup.rs:983–990`

The candidate for removal is checked using plaintext freshness before it is deleted. This check does not prove which key owns it.

```rust
let Some(loser) = expect.plain_freshness(snaps[i], &mut budget) else {
    continue;
};
if !held.iter().all(|(h, _)| not_older(h, &loser)) {
    tracing::debug!(path = %path.display(), "kept a snapshot whose bucket holder is older");
    continue;
}
match fs::remove_file(path) {
```

Source entry R04.12.

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/synced.rs:1037–1049`

<a id="finding-5"></a>

### Finding 5. A selected QR image can monopolize the scanner after timeout

**Medium severity** · **High confidence** · Unbounded decoder execution time (CWE-400)  
Rule `vault.qr.decode-budget` · Source entries R01.5, R02.2, R03.16, R04.15

A supplier of a QR image can keep the background decoder busy after the 10-second scan deadline. Further QR scans are declined until the first decode finishes or the app restarts.

**Root cause**

Byte, dimension and concurrency limits constrain admission. Once admitted, grid detection runs to completion. The timeout changes the UI state, while the guard that controls new work stays held by the decoder.

**Assessment**

- Severity — The effect is confined to QR import and CPU consumption on the local device, but a single selected file can keep the feature unavailable beyond the user-visible deadline.
- Confidence — The decoder processes admitted pixels synchronously. A separate timer completes the UI request without canceling the worker. The single-worker guard rejects subsequent scans until that worker finishes.

**Validation limits**

- The UI remains responsive and only one decode runs concurrently. The elapsed time for particular images was not measured in this scan.

**Suggested fix**

Give QR decoding a work budget or run it in a helper that can be terminated. Release the scanner for the next request once the timed-out work has stopped.

**Regression tests from the checkpoint**

- Verify a deliberately delayed test decoder is stopped at the deadline and a subsequent ordinary scan can start immediately.

#### Code evidence

**User-selected QR image** · `crates/vault-app/src/state/qr.rs:201–207`

A scan starts for an image selected while editing a TOTP field.

```rust
pub fn scan_totp_qr_image(&mut self, key: u64, path: PathBuf, cx: &mut Context<Self>) {
    if !self.is_editing() || self.qr_scanning || self.decode_still_running(cx) {
        return;
    }
    let target = self.scan_target(key);
    self.run_scan(target, path, cx);
}
```

**Synchronous grid detection** · `crates/vault-macos/src/qr.rs:158–167`

Accepted pixels enter a detector with no cancellation input.

```rust
fn decode_into(width: usize, height: usize, pixels: &[u8], out: &mut Vec<SecretString>) {
    if !within_caps(width, height) || width.checked_mul(height) != Some(pixels.len()) {
        return;
    }
    let mut found: Vec<((i32, i32), SecretString)> = no_code_on_panic(|| {
        let mut img = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
            pixels[y * width + x]
        });
        img.detect_grids()
            .into_iter()
```

**UI deadline reports a result** · `crates/vault-app/src/state/qr.rs:275–282`

The deadline updates scan completion without stopping its background task.

```rust
let deadline = cx.background_executor().timer(SCAN_DEADLINE);
cx.spawn(async move |this, cx| {
    deadline.await;
    this.update(cx, |this, cx| {
        this.scan_finished(scan_gen, target, None, cx)
    })
    .ok();
})
```

**Busy decoder prevents another scan** · `crates/vault-app/src/state/qr.rs:227–235`

Until the decode guard drops, all subsequent QR scans are refused.

```rust
/// Refuses a new scan while an abandoned decode (past its deadline, or from before a
/// lock) is still running, with a toast: at most one decode is in flight (L-35).
fn decode_still_running(&mut self, cx: &mut Context<Self>) -> bool {
    let running = self.qr_decoding.load(Ordering::Acquire);
    if running {
        self.show_toast(STILL_SCANNING, cx);
    }
    running
}
```

#### Additional excerpts from contributing reviews

**Selected image begins scanning** · `crates/vault-app/src/state/qr.rs:188–195`

A chosen path is forwarded to the image scanner.

```rust
fn image_picked(&mut self, target: ScanTarget, path: Option<PathBuf>, cx: &mut Context<Self>) {
    if let Some(path) = path
        && !self.qr_scanning
        && !self.scan_outlived(&target)
        && !self.decode_still_running(cx)
    {
        self.run_scan(target, path, cx);
    }
```

Source entry R02.2.

**Grid search over bounded pixels** · `crates/vault-macos/src/qr.rs:162–167`

The decoder runs a synchronous grid search without cancellation.

```rust
let mut found: Vec<((i32, i32), SecretString)> = no_code_on_panic(|| {
    let mut img = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| {
        pixels[y * width + x]
    });
    img.detect_grids()
        .into_iter()
```

Source entry R02.2.

**Active decoder gates the next scan** · `crates/vault-app/src/state/qr.rs:229–234`

Subsequent requests depend on the background guard being released.

```rust
fn decode_still_running(&mut self, cx: &mut Context<Self>) -> bool {
    let running = self.qr_decoding.load(Ordering::Acquire);
    if running {
        self.show_toast(STILL_SCANNING, cx);
    }
    running
```

Source entry R02.2.

**Worker lifetime** · `crates/vault-app/src/state/qr.rs:259–265`

The job owns the decoding guard until the synchronous scan returns.

```rust
let task = cx.background_executor().spawn(async move {
    let _decoding = decoding;
    #[cfg(test)]
    if let Some(gate) = gate {
        gate.await.ok();
    }
    scan_checked(&*scanner, &path)
```

Source entry R03.16.

**UI deadline** · `crates/vault-app/src/state/qr.rs:274–280`

The independent timer ends the UI operation without cancelling the worker.

```rust
.detach();
let deadline = cx.background_executor().timer(SCAN_DEADLINE);
cx.spawn(async move |this, cx| {
    deadline.await;
    this.update(cx, |this, cx| {
        this.scan_finished(scan_gen, target, None, cx)
    })
```

Source entry R03.16.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/qr.rs:227–234`
- `crates/vault-app/src/state/qr.rs:249–265`
- `crates/vault-macos/src/qr.rs:158–170`

<a id="finding-6"></a>

### Finding 6. One imported history timestamp can block a whole-vault restore

**Medium severity** · **High confidence** · Invalid timestamp accepted into persistent state (CWE-1284)  
Rule `vault.import.history-timestamp` · Source entries R01.6, R03.5

A 1Password import can introduce a history timestamp that prevents an affected backup from being restored, including its unrelated entries. The problem persists in later backups that retain the item and timestamp.

**Root cause**

The seconds-to-milliseconds conversion saturates on overflow and retains the result. The application stores it with the item. When restoring a live or trashed item, the restore planner must find a timestamp strictly greater than all its history.

**Assessment**

- Severity — An import supplier can disable the normal restore operation for backups containing the affected item. A backup viewer and older unaffected snapshots can still provide recovery.
- Confidence — The importer stores a saturated timestamp as valid item history. Restore considers that history when choosing a strictly later revision for each restored item, and one unrepresentable revision causes the whole staged restore to return an error.

**Validation limits**

- The observed consequence is unavailable in-place restore of affected snapshots. Existing backup bytes remain available.

**Suggested fix**

Validate timestamp conversion and range during import. Provide a recovery path for existing affected snapshots that identifies the offending item and permits restoration of unaffected contents.

**Regression tests from the checkpoint**

- Check that out-of-range history times cannot enter a new vault and that existing affected snapshots support recovery of their other entries.

#### Code evidence

**History timestamp conversion** · `crates/vault-core/src/import/model.rs:585–588`

Conversion keeps a saturated value and ranks it among the most recent entries.

```rust
let at = time.0.unwrap_or(0).saturating_mul(1000);
let pos = kept.partition_point(|(t, _, _)| *t >= at);
if pos < MAX_HISTORY {
    kept.insert(pos, (at, value, cost));
```

**Imported history remains unchanged** · `crates/vault-core/src/import.rs:968–972`

The timestamp is attached to the saved history entry.

```rust
for (replaced_at, v) in &details.password_history.0 {
    budget.charge_history(v.expose_secret())?;
    item.history.push(HistoryEntry {
        value: SecretString::new(v.expose_secret().clone()),
        replaced_at: *replaced_at,
```

**Restore includes history timestamps** · `crates/vault-core/src/vault/restore.rs:356–361`

Saved and removed history both contribute to the item’s greatest revision.

```rust
std::iter::once(item.modified_at)
    .chain(attrs.into_iter().flatten())
    .chain(item.fields.iter().map(|f| f.modified_at))
    .chain(item.history.iter().map(|h| h.replaced_at))
    .chain(item.removed_history.iter().copied())
    .chain(item.removed_fields.iter().map(|m| m.removed_at))
```

**Restore requires a greater revision** · `crates/vault-core/src/vault/restore.rs:265–272`

If the next revision is unrepresentable, planning exits before staged items are committed.

```rust
// The greatest stamp either vault holds for this id.
let newest = ours.into_iter().chain(theirs).map(newest_stamp).max();
let newest = newest.unwrap_or(0);
match (ours, theirs) {
    (_, Some(b)) if !b.is_deleted() || b.is_trashed() => {
        // The backup's content must win strictly.
        let t = now.max(newest.checked_add(1).ok_or_else(exhausted)?);
        let item = restored_item(ours, b, &current_refs, same_key, t, self.device_id);
```

**The sync restore propagates the failure** · `crates/vault-sync/src/synced/restore.rs:335–338`

An item-level revision failure aborts the ordinary restore operation.

```rust
let now = wall_ms();
let report = current
    .restore_content_from(&backup, source, now)
    .map_err(restore_error)?;
```

#### Additional excerpts from contributing reviews

**Stored history** · `crates/vault-core/src/import.rs:968–975`

The converted time is copied into the imported history.

```rust
for (replaced_at, v) in &details.password_history.0 {
    budget.charge_history(v.expose_secret())?;
    item.history.push(HistoryEntry {
        value: SecretString::new(v.expose_secret().clone()),
        replaced_at: *replaced_at,
        // Imported history is not tied to a field id (lead decision: importers only
        // gain ids through `Field::new`, nothing else changes).
        field_id: None,
```

Source entry R03.5.

**Desktop import** · `crates/vault-app/src/state/transfer.rs:412–417`

The application inserts imported items into the current vault.

```rust
let result = vault.edit(|v| {
    for item in items {
        v.insert(item, now);
    }
    Ok(())
});
```

Source entry R03.5.

<a id="finding-7"></a>

### Finding 7. Accumulated sync conflicts can delay locking even a clean vault

**Medium severity** · **High confidence** · Unbounded aggregate work during lock (CWE-407)  
Rule `vault.sync.lock-conflict-work` · Source entries R01.7

A synced-folder writer can cause a clean vault to spend increasing time processing remembered conflict names before the user’s lock completes. The plaintext session and clipboard cleanup wait for that work.

**Root cause**

Malformed conflict candidates are remembered per path. During lock, each entry scans the growing pending list and normalizes paths again. This can take quadratic work before the core releases the unlocked vault.

**Assessment**

- Severity — A sync-folder writer can cause prolonged local lock processing by accumulating distinct unreadable entries. Confidentiality impact depends on what was visible before the lock request.
- Confidence — The watcher limits individual batches. Its unreadable-candidate history accumulates across batches, and dropping the session runs a linear search for each remembered entry before releasing the unlocked vault.

**Validation limits**

- No timing benchmark was run. The delay depends on the retained candidate count and device. An individual watcher poll is bounded.

**Suggested fix**

Release the unlocked session and clear UI and clipboard state before conflict bookkeeping. Bound remembered work and use keyed deduplication with paged rechecks.

**Regression tests from the checkpoint**

- Verify that locking a clean vault completes promptly with a large synthetic backlog and defers bounded conflict processing until after cleanup.

#### Code evidence

**Unreadable conflict report** · `crates/vault-sync/src/synced/reconcile.rs:693–697`

A parse failure in a sync candidate reaches the history collection.

```rust
}
Err(e) => {
    tracing::debug!(path = %path.display(), error = %e, "leaving unreadable conflict candidate in place");
    self.report_unreadable(path, hash);
    return None;
```

**Unreadable paths retained across polls** · `crates/vault-sync/src/synced/reconcile.rs:855–861`

Each distinct unreadable entry is retained beyond the bounded watcher batch.

```rust
fn report_unreadable(&mut self, path: &Path, hash: [u8; 32]) {
    let key = package::path_key(path);
    let prev = self
        .unreadable_conflicts
        .insert(key, (path.to_owned(), hash));
    if prev.is_none_or(|(_, h)| h != hash) {
        tracing::info!(path = %path.display(), "conflict candidate cannot be used; left in place");
```

**Repeated searches before releasing the vault** · `crates/vault-sync/src/synced.rs:670–679`

Each retained path scans a growing vector before clearing the unlocked state.

```rust
for (key, path) in recheck {
    if !self
        .pending_conflicts
        .iter()
        .any(|p| package::path_key(p) == key)
    {
        self.pending_conflicts.push(path);
    }
}
self.unlocked = None;
```

**UI waits for core lock** · `crates/vault-app/src/state.rs:1713–1717`

Subsequent UI and clipboard cleanup waits for lock_vault to return.

```rust
if let Some(vault) = self.vault.as_mut() {
    // The watcher keeps running: vault-sync needs it to see changes made while
    // locked, and it holds no key material.
    let outcome = lock_vault(vault);
    self.report_lock(save_error.as_deref(), &outcome);
```

<a id="finding-9"></a>

### Finding 9. Notarization fallback exposes a reusable password in process arguments

**Medium severity** · **High confidence** · Credentials exposed through process arguments (CWE-214)  
Rule `vault.release.notary-argv` · Source entries R01.9, R02.15, R03.14, R04.8

During a release that uses the environment-variable fallback, a release-host process or monitoring system with visibility into process arguments can capture the notarization password.

**Root cause**

The script turns an environment-supplied password into a temporary Keychain profile, passing the secret to the credential-storage command on its command line.

**Assessment**

- Severity — Exposure requires a release using the fallback and an observer of process arguments on the release host. The exposed value is a reusable Apple app-specific password.
- Confidence — The fallback expands the real password variable into a child command’s arguments. Redirecting the output and promptly deleting the temporary profile leave the original process arguments observable during invocation.

**Validation limits**

- No real credentials or process lists were accessed. Actual observers and credential authority depend on the release-host configuration; signing-key access was not established.

**Suggested fix**

Use a preprovisioned Keychain profile or supported secure input mechanism and remove the password-bearing command-line fallback.

**Regression tests from the checkpoint**

- Verify every supported notarization path starts child processes without a password-bearing argument.

#### Code evidence

**Real submission selects credential profile** · `scripts/package.sh:183–192`

An operator can select the fallback instead of supplying an existing Keychain profile.

```text
if [[ -n "${VAULT_NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
  run_guarded xcrun notarytool submit "$file" \
    --keychain-profile "$VAULT_NOTARY_KEYCHAIN_PROFILE" --wait
elif [[ $DRY_RUN -eq 1 ]]; then
  echo "warning: notary password would be passed on a command line (non-preferred); prefer VAULT_NOTARY_KEYCHAIN_PROFILE" >&2
  echo "[dry-run] xcrun notarytool store-credentials <temp-profile> --apple-id *** --team-id *** --password *** --no-validate (once)"
  echo "[dry-run] xcrun notarytool submit $file --keychain-profile <temp-profile> --wait"
else
  ensure_temp_profile
  xcrun notarytool submit "$file" --keychain-profile "$TEMP_PROFILE" --wait
```

**Password expanded into a child process argument** · `scripts/package.sh:174–177`

The value becomes visible to mechanisms that record or inspect process arguments.

```text
xcrun notarytool store-credentials "$name" \
  --apple-id "$VAULT_NOTARY_APPLE_ID" \
  --team-id "$VAULT_NOTARY_TEAM_ID" \
  --password "$VAULT_NOTARY_PASSWORD" --no-validate >/dev/null
```

#### Additional excerpts from contributing reviews

**Fallback selects temporary profile creation** · `scripts/package.sh:190–192`

A real fallback submission invokes credential provisioning.

```bash
else
  ensure_temp_profile
  xcrun notarytool submit "$file" --keychain-profile "$TEMP_PROFILE" --wait
```

Source entry R02.15.

**Existing profile avoids this disclosure** · `scripts/package.sh:183–185`

The alternative supported path submits only the profile reference.

```bash
if [[ -n "${VAULT_NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
  run_guarded xcrun notarytool submit "$file" \
    --keychain-profile "$VAULT_NOTARY_KEYCHAIN_PROFILE" --wait
```

Source entry R02.15.

**Other locations cited by the checkpoint**

- `scripts/package.sh:169–177`

<a id="finding-10"></a>

### Finding 10. Copying selected vault text bypasses clipboard privacy and expiry

**Medium severity** · **High confidence** · Unprotected transfer to a shared clipboard (CWE-200)  
Rule `vault.desktop.selection-clipboard` · Source entries R01.10

Selecting text inside a rendered vault note and pressing Copy sends it to the ordinary macOS clipboard. Selecting an unprotected text field in the editor has the same effect. A clipboard history utility can keep the selected text after the vault locks, including a recovery code stored in a note.

**Root cause**

The note renderer enables the toolkit selection handler. The editor installs Vault’s copy interceptor only for selected field kinds. The pinned toolkit directly writes copied selections to the general pasteboard. Vault tracks and clears only copies made through its own handler.

**Assessment**

- Severity — A clipboard history utility can retain selected notes or editor values after lock. Eligible devices may also receive the selection through Universal Clipboard. The exposed data is limited to the user’s selection.
- Confidence — The rendered note delegates selection to the pinned text component. Its Copy action writes the selection as an ordinary string, and the macOS backend uses the general pasteboard without the concealed marker or host-only flag. Editing protects only sensitive single-line kinds. Neither route registers these selections for expiry or lock cleanup.

**Validation limits**

- The explicit row Copy button uses the protected path. Offline dependency checks confirmed gpui-base 0.8.1 src/text/text_view.rs:794–800 and src/input/base/state.rs:3115–3132, and gpui-pre-macos 0.3.10 src/pasteboard.rs:203–209. Actual clipboard retention or cross-device delivery depends on local settings and was not exercised.

**Suggested fix**

Route copy and cut from every vault-derived text selection through Vault’s concealed, host-only clipboard handler. Keep this behavior consistent across the main window, item windows and backup views.

**Regression tests from the checkpoint**

- Copy a selection from a rendered note and from an ordinary item field in the editor. Verify the concealed marker, host-local option, configured expiry and clearing on lock.

#### Code evidence

**Decrypted note enters the shared renderer** · `crates/vault-app/src/screens/main/detail.rs:1033–1039`

A notes field is rendered with its plaintext value in the item detail view.

```rust
// GFM Markdown (owner 2026-10-31; safety rules in `notes`).
FieldKind::Notes => div()
    .debug_selector(move || format!("field-notes {ix}"))
    .w_full()
    .min_w_0()
    .child(super::notes::notes_view(("notes", ix), value, self.state))
    .into_any_element(),
```

**Framework selection enabled on vault text** · `crates/vault-app/src/screens/main/notes.rs:63–68`

The view delegates copying a selected source fragment to the toolkit.

```rust
) -> TextView {
    let link_state = state.clone();
    TextView::markdown(id, resolve_references(&hard_breaks(source)))
        .selectable(true)
        .selection_format(SelectionFormat::Source)
        .scrollable(false)
```

**Field-kind test limits protected editor copying** · `crates/vault-app/src/screens/main/editor.rs:1181–1186`

Notes and ordinary field inputs fall outside the protected copy wrapper.

```rust
let notes = matches!(row.value, ValueInput::Area(_));
// A revealed secret copies through the concealed, auto-clearing pasteboard path.
let sensitive_input = match &row.value {
    ValueInput::Line(input) if field.kind.is_sensitive() => Some(input.clone()),
    _ => None,
};
```

**Only protected writes are registered** · `crates/vault-app/src/clipboard.rs:63–66`

The expiry and lock state is recorded only when the Vault-owned clipboard path runs.

```rust
pub fn copy(&mut self, text: &SecretString) -> Option<u64> {
    self.generation = self.generation.wrapping_add(1);
    self.ours = self.board.write_concealed(text);
    self.ours.map(|_| self.generation)
```

**Lock clears recorded clipboard writes** · `crates/vault-app/src/clipboard.rs:76–80`

An ordinary selection copy is not cleared on the vault's behalf.

```rust
/// Clears the pasteboard if nobody wrote to it since our copy. Called on lock.
pub fn clear_if_ours(&mut self) {
    if let Some(cc) = self.ours.take() {
        self.board.clear_if_unchanged(cc);
    }
```

<a id="finding-11"></a>

### Finding 11. Imported passwords can block the desktop UI during strength analysis

**Medium severity** · **High confidence** · Unbounded aggregate work on the UI thread (CWE-400)  
Rule `vault.desktop.strength-audit-budget` · Source entries R01.11, R04.10

Importing many distinct passwords can make the desktop unresponsive while it scores the vault. The same work runs again on subsequent edits. Lock events and autosave must wait for the UI thread.

**Root cause**

After inserting imported items, the UI calls vault_changed before scheduling autosave. The state update walks every live item and calls the strength estimator for each distinct password. Its cache is discarded on return.

**Assessment**

- Severity — A user-approved import can create prolonged local UI unavailability that recurs on later changes. Its duration depends on password count, contents and device performance.
- Confidence — The desktop calls the strength audit synchronously during a vault state update. The scorer limits characters per password and deduplicates equal values within one audit. Each distinct value still incurs a score, with no total time budget or opportunity to yield.

**Validation limits**

- The import limit and per-password truncation bound the total. No end-to-end delay was measured. Credential disclosure was not established.

**Suggested fix**

Run strength analysis in cancellable background work, cache results safely across ordinary changes, and prioritize lock and save over analysis.

**Regression tests from the checkpoint**

- Verify that importing a large batch of distinct test passwords leaves the UI responsive and lets a lock request preempt analysis.

**Additional source-review check**

Check that locking or changing vaults discards incomplete audit results.

#### Code evidence

**State refresh precedes autosave** · `crates/vault-app/src/state/transfer.rs:422–425`

An accepted import causes a synchronous vault refresh.

```rust
self.vault_changed();
self.schedule_autosave(cx);
let noun = if count == 1 { "item" } else { "items" };
self.show_toast(format!("{count} {noun} imported"), cx);
```

**UI update runs the complete audit** · `crates/vault-app/src/state/session.rs:179–185`

The update must finish strength analysis before yielding.

```rust
// Password warnings depend only on the contents, so audit here, not per refresh.
self.listing.issues = Rc::new(
    self.unlocked_vault()
        .map(crate::audit::audit)
        .unwrap_or_default(),
);
self.refresh();
```

**Distinct values invoke the estimator** · `crates/vault-app/src/audit.rs:157–164`

The input batch controls the number of distinct estimator calls.

```rust
let mut issues = Issues::new();
for item in vault.items() {
    let mut found = Vec::new();
    for (field, value) in passwords(item) {
        // Every value was entered by the first pass.
        let seen = by_value.entry(value).or_default();
        let bits = *seen.bits.get_or_insert_with(|| strength_bits(value));
        let count = seen.ids.len();
```

**Per-password scoring limit** · `crates/vault-core/src/generator.rs:217–225`

Only the length of one scored value is limited here; the caller controls the total number of scores.

```rust
pub fn strength_bits(pw: &str) -> f64 {
    let mut scored: Zeroizing<String> = Zeroizing::new(String::with_capacity(
        pw.len().min(4 * STRENGTH_SCORED_CHARS),
    ));
    scored.extend(pw.chars().take(STRENGTH_SCORED_CHARS));
    if scored.is_empty() {
        return 0.0;
    }
    let log10 = zxcvbn::zxcvbn(&scored, &[]).guesses_log10();
```

#### Additional excerpts from contributing reviews

**Synchronous password audit** · `crates/vault-app/src/state/session.rs:179–184`

The refresh executes a whole-vault audit synchronously.

```rust
// Password warnings depend only on the contents, so audit here, not per refresh.
self.listing.issues = Rc::new(
    self.unlocked_vault()
        .map(crate::audit::audit)
        .unwrap_or_default(),
);
```

Source entry R04.10.

**Per-value scoring** · `crates/vault-app/src/audit.rs:158–164`

The loop scores each distinct password within a new invocation-local cache.

```rust
for item in vault.items() {
    let mut found = Vec::new();
    for (field, value) in passwords(item) {
        // Every value was entered by the first pass.
        let seen = by_value.entry(value).or_default();
        let bits = *seen.bits.get_or_insert_with(|| strength_bits(value));
        let count = seen.ids.len();
```

Source entry R04.10.

**Security deadlines** · `crates/vault-app/src/state.rs:1845–1850`

Clipboard expiry and idle locking are handled through the same GUI state context.

```rust
let slept = self.last_tick.slept_until(now);
self.last_tick = now;
self.expire_clipboard_if_due(now);
if self.should_auto_lock(system_idle_secs, now, slept) {
    self.lock(cx);
}
```

Source entry R04.10.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/audit.rs:147–164`
- `crates/vault-app/src/state.rs:1843–1850`

<a id="finding-12"></a>

### Finding 12. A locked Mac can still unlock with Touch ID after a remote password change

**Medium severity** · **High confidence** · Inconsistent password reauthentication after a credential change (CWE-287)  
Rule `vault.biometric.remote-password-change` · Source entries R01.12

A device that receives a password-only change while its vault is already locked can accept an enrolled fingerprint without asking for the new master password. This residual behavior is documented in specs/05-ui.md:44.

**Root cause**

Only an unlocked merge compares the old and new password-slot identities and sets the reauthentication requirement. A locked device adopts the new file without performing that comparison. Biometric unlock still has a valid enclave slot.

**Assessment**

- Severity — An otherwise eligible enrolled biometric can open the updated vault without the new master password. This requires the change to arrive while the Mac is locked or offline and the vault key to remain unchanged.
- Confidence — A password-only change preserves the enclave slot. Locked reconciliation emits only ChangedWhileLocked, which the desktop ignores. The password-required marker is set for a different event raised by an unlocked merge. The biometric branch can therefore open the updated vault.

**Validation limits**

- Touch ID enrollment, a successful biometric match, and all other local eligibility checks remain prerequisites. Rotating the vault key removes the enclave slot. A signed hardware deployment was not tested.

**Suggested fix**

Store the authenticated password-slot identity at the last password unlock. On biometric unlock, verify that identity before releasing any vault content, and require the password when it has changed.

**Regression tests from the checkpoint**

- Exercise a remote password-only change while the other vault is locked and while its app is closed. Confirm both paths require the new password before showing items.

#### Code evidence

**Password-only change preserves other slots** · `crates/vault-core/src/vault.rs:1940–1944`

A previously enrolled enclave slot remains usable in the changed vault.

```rust
for slot in self.header.slots.iter_mut().filter_map(Slot::as_key_mut) {
    if slot.kind != SlotKind::Password {
        continue;
    }
    let mut fresh = new_slot(
```

**Locked reconciliation skips the password comparison** · `crates/vault-sync/src/synced/reconcile.rs:220–225`

The locked branch adopts the file for the next unlock and reports only a generic change.

```rust
// Step 5: locked. The on-disk copy becomes what the next unlock opens; the last
// verified copy is kept in case this one turns out tampered.
if self.unlocked.is_none() {
    self.replace_locked_unverified(theirs);
    self.emit(SyncEvent::ChangedWhileLocked);
    return Ok(false);
```

**Desktop ignores a generic locked change** · `crates/vault-app/src/state/sync.rs:645–648`

The generic event does not set the device’s password-required marker.

```rust
}
// vault-sync re-reads the file at the next unlock.
SyncEvent::ChangedWhileLocked => {}
SyncEvent::ConflictAbsorbed { report, .. } => {
```

**Biometric credential opens the preserved slot** · `crates/vault-app/src/state/touch_id.rs:521–524`

When the remaining local eligibility checks succeed, the enclave credential opens the changed vault.

```rust
let result = bio
    .unlock(vault_id, &reason)
    .map(|(slot, kek)| vault.unlock_with_kek(slot, &kek));
(vault, result)
```

**Unlocked merge checks password-slot identity** · `crates/vault-sync/src/synced/reconcile.rs:397–406`

An unlocked peer compares authenticated password state before and after the merge.

```rust
let password_before = PasswordSlots::of(ours.header());
let report = match ours.merge_from(&theirs) {
    Ok(r) => r,
    Err(e) => {
        self.emit_error(e.into());
        return false;
    }
};
let password_changed =
    report.header_updated && PasswordSlots::of(ours.header()) != password_before;
```

<a id="finding-13"></a>

### Finding 13. An accepted import can prevent both saving and recovery of pending edits

**Medium severity** · **High confidence** · Missing aggregate validation before commit (CWE-20)  
Rule `vault.import.aggregate-size` · Source entries R01.13, R02.14, R04.7

A file that fits the import limit can make a populated vault too large to save. The app reports that the import succeeded. If the session locks before the excess is removed, pending changes can be lost because its recovery snapshot exceeds the same limit.

**Root cause**

The import budget covers a batch, while the actual file limit applies to the whole vault. The UI commits to live memory and schedules persistence later. The fallback that normally preserves dirty edits also refuses the combined state.

**Assessment**

- Severity — A supplied import must fit its own budget but take a populated vault beyond the persistence cap. Previously saved data remains intact; pending edits can be lost when the session locks.
- Confidence — The GUI inserts the batch into the live vault before checking the size of the complete serialized state. Both the primary writer and emergency backup enforce the same cap, and lock drops the unlocked session after the recovery attempt.

**Validation limits**

- Existing durable snapshots and primary contents survive. A user who reduces the vault size and saves before locking can avoid the loss.

**Suggested fix**

Stage the import and validate the final serialized vault size before committing. On failure, retain the previous session state and its independently pending edits.

**Regression tests from the checkpoint**

- Import a valid batch into a near-capacity vault that has an unsaved edit. Verify a refused import leaves that edit recoverable through a subsequent lock.

#### Code evidence

**Per-import budget** · `crates/vault-core/src/import.rs:96–101`

The batch budget does not incorporate the existing live vault.

```rust
/// Most items one CSV or 1PUX import may produce (security review 2026-11-26 L-16).
const MAX_IMPORT_ITEMS: usize = 100_000;
/// Most bytes of titles, tags, field names, field values and history values one CSV or 1PUX
/// import may produce: the 64 MiB vault file cap, which a larger import could never be saved
/// under anyway (L-16).
const MAX_IMPORT_BYTES: usize = 64 * 1024 * 1024;
```

**Import mutates live state** · `crates/vault-app/src/state/transfer.rs:412–417`

The loop commits imported items without preflighting the combined serialized size.

```rust
let result = vault.edit(|v| {
    for item in items {
        v.insert(item, now);
    }
    Ok(())
});
```

**Primary rejects an oversized state** · `crates/vault-sync/src/synced.rs:964–966`

Size validation occurs after the import has become part of the live session.

```rust
fn write(&mut self, bytes: &[u8], mode: Mode) -> Result<Result<(), SyncError>, SyncError> {
    check_vault_size(bytes)?;
    let written = write_atomic_stat(&self.file, bytes, mode)?;
```

**Emergency backup has the same limit** · `crates/vault-sync/src/backup.rs:897–900`

The dirty-state recovery path also rejects the combined state.

```rust
) -> Result<(PathBuf, Result<(), SyncError>), SyncError> {
    // A snapshot nothing could read back is not a backup (03 §2 read cap).
    crate::synced::check_vault_size(bytes)?;
    ensure_backups_dir(dir)?;
```

**Failed preservation still closes the session** · `crates/vault-sync/src/synced.rs:643–650`

Lock reports the failure and drops the in-memory session.

```rust
            )));
            LockOutcome::Unpreserved(e)
        }
    },
    _ => LockOutcome::Clean,
};
self.drop_session();
outcome
```

#### Additional excerpts from contributing reviews

**Success precedes persistence** · `crates/vault-app/src/state/transfer.rs:422–426`

The UI schedules autosave and immediately announces the count.

```rust
self.vault_changed();
self.schedule_autosave(cx);
let noun = if count == 1 { "item" } else { "items" };
self.show_toast(format!("{count} {noun} imported"), cx);
count
```

Source entry R02.14.

**Serialized file-size cap** · `crates/vault-sync/src/synced.rs:1600–1607`

The combined vault can fail this size check, even when the import itself was valid.

```rust
pub(crate) fn check_vault_size(bytes: &[u8]) -> Result<(), SyncError> {
    let len = bytes.len() as u64;
    if len > MAX_VAULT_FILE_SIZE {
        return Err(SyncError::VaultTooLarge {
            bytes: len,
            cap: MAX_VAULT_FILE_SIZE,
        });
    }
```

Source entry R02.14.

**Over-limit recovery is refused** · `crates/vault-sync/tests/untrusted_disk.rs:919–925`

The existing regression test records an unpreserved lock and no new backup.

```rust
let backups_before = names(&home);
v.edit(|vault| vault.insert(huge_item(), NOW)).unwrap();
match v.lock() {
    LockOutcome::Unpreserved(e) => assert_too_large(&e),
    other => panic!("{other:?}"),
}
assert_eq!(names(&home), backups_before);
```

Source entry R02.14.

**Size limit on primary** · `crates/vault-sync/src/synced.rs:845–849`

The later save enforces the size limit against all serialized content.

```rust
let bytes = vault.serialize();
// Never write what a read would refuse (03 §2, finding M1): checked before the
// re-parse and before any temp file; `dirty` stays set.
check_vault_size(&bytes)?;
let locked = LockedVault::parse(&bytes)?;
```

Source entry R04.7.

**Lock drops in-memory state** · `crates/vault-sync/src/synced.rs:644–650`

The lock path drops the session even when the dirty state could not be preserved.

```rust
            LockOutcome::Unpreserved(e)
        }
    },
    _ => LockOutcome::Clean,
};
self.drop_session();
outcome
```

Source entry R04.7.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/transfer.rs:412–425`
- `crates/vault-sync/src/synced.rs:636–649`
- `crates/vault-sync/src/backup.rs:899`

<a id="finding-15"></a>

### Finding 15. A replayed vault can displace the local snapshot containing a newer credential

**Medium severity** · **High confidence** · Insufficient evidence of content freshness before pruning (CWE-345)  
Rule `vault.backup.divergent-retention` · Source entries R01.15, R02.4, R03.7, R04.13

After a storage writer replays an older authentic vault, an unrelated later edit can make its snapshot appear current. When retention runs, the app can remove a local recovery snapshot containing a credential revision missing from the replayed branch.

**Root cause**

Normal saves produce authentic snapshots on the replayed branch. A greater modification time on one item can advance the maximum for the whole vault. If retention places both snapshots in the same bucket, the aggregate freshness comparison cannot identify the missing revision.

**Assessment**

- Severity — A sync writer can influence deletion of local recovery history without local backup access. An authentic earlier vault, a later ordinary edit, and retention-eligible snapshots are required. The impact is loss of recovery for a divergent item revision.
- Confidence — Retention authenticates a candidate holder but compares only the greatest item timestamp, the password-slot timestamp and the item count. Those aggregates can all match or advance while a particular item has older content. The local pruning decision uses that comparison before unlinking the snapshot.

**Validation limits**

- Whole-file replay itself is a stated format limitation. This finding concerns its effect on separate, local recovery history. Alternate backups or provider history can still permit recovery; ordinary retention does intentionally age out snapshots.

**Suggested fix**

Preserve a protected recovery point when rollback or divergence is detected. Before pruning that recovery point, verify content continuity or require the owner to resolve the divergence.

**Regression tests from the checkpoint**

- Check that a later edit to an unrelated item cannot displace the only local recovery point for a divergent credential after a whole-file rollback.

#### Code evidence

**Ordinary saves can create a new snapshot** · `crates/vault-sync/src/synced.rs:991–997`

A legitimate save on a replayed branch can become the later retention holder.

```rust
let now = SystemTime::now();
// Only validated, past snapshots of our own count (L-04).
let newest = backup::newest_snapshot(&dir, &self.expect(None), now);
if !backup::should_snapshot(newest, now) {
    return;
}
if let Err(e) = self.snapshot(bytes, now, BackupKind::Snapshot) {
```

**Competing snapshots fall into retention buckets** · `crates/vault-sync/src/backup.rs:340–346`

An older snapshot can become a deletion candidate when another snapshot holds its bucket.

```rust
fn take(map: &mut HashMap<i64, usize>, bucket: i64, i: usize) -> Fate {
    match map.get(&bucket) {
        Some(&w) => Fate::Delete(vec![w]),
        None => {
            map.insert(bucket, i);
            Fate::Keep
        }
```

**Only aggregate values are compared** · `crates/vault-sync/src/backup.rs:535–539`

The comparison can succeed despite divergent content in a specific item.

```rust
pub(crate) fn not_older(holder: &Freshness, loser: &Freshness) -> bool {
    holder.max_item_modified_at >= loser.max_item_modified_at
        && holder.slots_modified_at >= loser.slots_modified_at
        && holder.item_count >= loser.item_count
}
```

**Local snapshot deletion** · `crates/vault-sync/src/backup.rs:983–991`

The comparison authorizes removal of the local recovery copy.

```rust
let Some(loser) = expect.plain_freshness(snaps[i], &mut budget) else {
    continue;
};
if !held.iter().all(|(h, _)| not_older(h, &loser)) {
    tracing::debug!(path = %path.display(), "kept a snapshot whose bucket holder is older");
    continue;
}
match fs::remove_file(path) {
    Ok(()) => deleted += 1,
```

#### Additional excerpts from contributing reviews

**Per-vault freshness summary** · `crates/vault-sync/src/event.rs:167–175`

The comparison reduces all item identifiers and versions to a maximum and a count.

```rust
pub fn of(locked: &LockedVault) -> Self {
    let (max, count) = locked
        .item_summaries()
        .fold((None, 0), |(max, n), (_, at)| (max.max(Some(at)), n + 1));
    Self {
        max_item_modified_at: max,
        slots_modified_at: locked.header().slots_modified_at,
        item_count: count,
    }
```

Source entry R02.4.

**Replacement authentication** · `crates/vault-sync/src/backup.rs:966–973`

A replacement is fully authenticated and supplies aggregate freshness.

```rust
let Some(held) = holders
    .iter()
    .map(|&w| {
        expect
            .authentic(snaps[w], &mut budget)
            .map(|f| (f, snaps[w].taken_at))
    })
    .collect::<Option<Vec<(Freshness, SystemTime)>>>()
```

Source entry R03.7.

**Normal save-to-retention path** · `crates/vault-sync/src/synced.rs:1038–1049`

The application supplies the current key and runs retention after a snapshot write.

```rust
let key = self.unlocked.as_ref().map(UnlockedVault::export_vault_key);
let (vault_id, device) = (self.locked.vault_id(), self.device_id);
let authenticate = |bytes: &[u8]| {
    let k = key.as_ref()?;
    let l = LockedVault::parse(bytes).ok()?;
    (l.vault_id() == vault_id && l.unlock_with_key(k, device).is_ok())
        .then(|| Freshness::of(&l))
};
let auth: Option<backup::Authenticate<'_>> = key.is_some().then_some(&authenticate);
let expect = self.expect(auth);
if let Err(e) =
    backup::apply_retention(&dir, &expect, now, self.retention_multiplier, &path)
```

Source entry R03.7.

**Freshness summary** · `crates/vault-sync/src/event.rs:167–174`

The fold reduces the item set to its count and largest timestamp, losing the relationship between each ID and revision.

```rust
pub fn of(locked: &LockedVault) -> Self {
    let (max, count) = locked
        .item_summaries()
        .fold((None, 0), |(max, n), (_, at)| (max.max(Some(at)), n + 1));
    Self {
        max_item_modified_at: max,
        slots_modified_at: locked.header().slots_modified_at,
        item_count: count,
```

Source entry R04.13.

**Delete superseded snapshot** · `crates/vault-sync/src/backup.rs:986–991`

If the comparison passes, retention removes the old snapshot.

```rust
if !held.iter().all(|(h, _)| not_older(h, &loser)) {
    tracing::debug!(path = %path.display(), "kept a snapshot whose bucket holder is older");
    continue;
}
match fs::remove_file(path) {
    Ok(()) => deleted += 1,
```

Source entry R04.13.

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/event.rs:165–175`

<a id="finding-16"></a>

### Finding 16. Editable settings can waive the master-password requirement for Touch ID

**Medium severity** · **High confidence** · Authentication policy integrity (CWE-345)  
Rule `biometric-policy-integrity` · Source entries R02.3, R03.4

A local settings writer can change the stored reauthentication state that determines when Touch ID may be used. On an enrolled Mac, someone able to pass Touch ID can then open a vault that should require the master password.

**Root cause**

The settings owner tag does not authenticate its policy payload. The application treats editable timestamps, attempt counts and persisted password-change state as authoritative when offering biometric unlock.

**Assessment**

- Severity — The changed policy removes an independent password requirement. It requires local settings write access and a successful current-set biometric match on that Mac.
- Confidence — Settings deserialization checks representation. The tag is separate from the policy contents; the release gate reads the timestamp and failure count from those contents before invoking biometric unlock.

**Validation limits**

- This requires access to the private local settings and a valid biometric enrollment and match; no biometric or encryption bypass was observed.

**Suggested fix**

Keep reauthentication state in device-protected storage with rollback protection. Require the master password when that state is missing, invalid or stale.

**Regression tests from the checkpoint**

- After a restart, editing or replaying settings must not extend Touch ID eligibility or clear a pending password requirement.

#### Code evidence

**Settings file loaded** · `crates/vault-app/src/persist.rs:162–166`

The app loads the per-vault policy from local settings.

```rust
pub fn load_settings_checked(dir: &Path) -> (Settings, bool) {
    let path = dir.join(SETTINGS_FILE);
    let error = match fs::read(&path) {
        Ok(bytes) => match parse_settings(&bytes) {
            Ok(settings) => return (settings.sanitized(), false),
```

**Owner tag and mutable policy are separate** · `crates/vault-app/src/state/local.rs:113–120`

The tag identifies a vault, while the policy is separately deserialized.

```rust
pub struct Tagged<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<LocalTag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    #[serde(flatten)]
    pub value: T,
}
```

**Password age and attempt checks** · `crates/vault-app/src/state/touch_id.rs:297–304`

The reauthentication decision uses the locally stored state.

```rust
let age = now.saturating_sub(policy.last_password_unlock_at);
if age > PASSWORD_MAX_AGE.as_secs() {
    return Err(TouchDenied::Expired);
}
if policy.failed_touch_attempts >= MAX_TOUCH_FAILURES {
    return Err(TouchDenied::TooManyFailures);
}
Ok(())
```

**Biometric release still required** · `crates/vault-app/src/state/touch_id.rs:520–524`

Keychain/Secure Enclave authentication still gates release of a slot key.

```rust
move || {
    let result = bio
        .unlock(vault_id, &reason)
        .map(|(slot, kek)| vault.unlock_with_kek(slot, &kek));
    (vault, result)
```

#### Additional excerpts from contributing reviews

**Policy lookup** · `crates/vault-app/src/state/touch_id.rs:241–245`

The pre-unlock path retrieves the policy by the plaintext vault ID.

```rust
pub(super) fn policy(&self) -> Option<&TouchIdPolicy> {
    self.settings
        .touch_id
        .get(&self.vault_id?)
        .map(|t| &t.value)
```

Source entry R03.4.

**Effective hardware check** · `crates/vault-macos/src/biometric.rs:381–385`

The key still requires the current enrolled biometrics on this device.

```rust
SecAccessControl::with_flags(
    None,
    kSecAttrAccessibleWhenUnlockedThisDeviceOnly.as_ref(),
    SecAccessControlCreateFlags::PrivateKeyUsage
        | SecAccessControlCreateFlags::BiometryCurrentSet,
```

Source entry R03.4.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/touch_id.rs:287–304`

<a id="finding-17"></a>

### Finding 17. Displaying an imported note can exhaust the desktop app’s memory

**Medium severity** · **High confidence** · Unbounded expansion during rendering (CWE-409)  
Rule `markdown-reference-expansion` · Source entries R02.10, R03.1, R04.1

A note supplied through CSV or 1PUX can expand far beyond its stored size when the user displays it. Rendering runs in the desktop view, so a saved item can repeatedly stall or terminate the app when reopened.

**Root cause**

URL filtering limits schemes, while reference substitution copies each destination anew. No cumulative output budget protects the GUI allocator.

**Assessment**

- Severity — The issue can disrupt the local password manager after an untrusted import. It requires the user to display the affected item. The stored vault remains recoverable through another interface.
- Confidence — The renderer stores link definitions once, then copies the entire destination for each reference into a new string. Neither the stored-note cap nor the link-label cap limits that expanded output.

**Validation limits**

- No payload was run and peak memory was not measured. This issue concerns local allocation; the renderer disables automatic image retrieval.

**Suggested fix**

Resolve reference destinations through shared storage or enforce an expanded-byte budget with a literal-text fallback.

**Regression tests from the checkpoint**

- Verify that many references to the same long destination render within a fixed memory budget and switch safely to literal text when necessary.

#### Code evidence

**Item view renders the stored note** · `crates/vault-app/src/screens/main/detail.rs:1033–1039`

The note field enters the Markdown view directly.

```rust
// GFM Markdown (owner 2026-10-31; safety rules in `notes`).
FieldKind::Notes => div()
    .debug_selector(move || format!("field-notes {ix}"))
    .w_full()
    .min_w_0()
    .child(super::notes::notes_view(("notes", ix), value, self.state))
    .into_any_element(),
```

**Referenced destinations are retained** · `crates/vault-app/src/screens/main/notes.rs:216–224`

The reference table accepts web destinations from the note.

```rust
let mut definitions: HashMap<String, &str> = HashMap::new();
for (line, kind) in lines.iter().zip(&kinds) {
    if *kind == LineKind::Definition
        && let Some((label, destination)) = parse_definition(line)
    {
        definitions.entry(label).or_insert(destination);
    }
}
definitions.retain(|_, d| is_web_link(d.trim_start_matches('<')));
```

**Every occurrence copies its destination** · `crates/vault-app/src/screens/main/notes.rs:660–665`

Total copied bytes can substantially exceed the input length.

```rust
if let Some(destination) = label.and_then(lookup) {
    out.push_str(&chunk[copied..after]);
    out.push('(');
    out.push_str(destination);
    out.push(')');
    copied = end;
```

**Expanded strings are appended to output** · `crates/vault-app/src/screens/main/notes.rs:282–286`

The full expanded text is materialized again for rendering.

```rust
out.push_str(&source[starts[next].min(source.len())..starts[i]]);
let chunk = &source[starts[i]..starts[j] - 1];
match rewritten {
    Some(r) if !list.is_some_and(|l| html_lists.contains(&l)) => out.push_str(&r),
    _ => out.push_str(chunk),
```

#### Additional excerpts from contributing reviews

**Reference definition** · `crates/vault-app/src/screens/main/notes.rs:510–515`

A single destination can span the rest of the line.

```rust
let (destination, after) = if rest.starts_with('<') {
    let end = rest.find('>')? + 1;
    (&rest[..end], &rest[end..])
} else {
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    (&rest[..end], &rest[end..])
```

Source entry R03.1.

**Second output buffer** · `crates/vault-app/src/screens/main/notes.rs:283–286`

The already-expanded chunk is copied into the final render input.

```rust
let chunk = &source[starts[i]..starts[j] - 1];
match rewritten {
    Some(r) if !list.is_some_and(|l| html_lists.contains(&l)) => out.push_str(&r),
    _ => out.push_str(chunk),
```

Source entry R03.1.

**Read-mode renderer** · `crates/vault-app/src/screens/main/notes.rs:64–66`

Conversion is synchronous before TextView creation.

```rust
let link_state = state.clone();
TextView::markdown(id, resolve_references(&hard_breaks(source)))
    .selectable(true)
```

Source entry R03.1.

**Item display** · `crates/vault-app/src/screens/main/detail.rs:1034–1038`

The field value is passed directly to the renderer.

```rust
FieldKind::Notes => div()
    .debug_selector(move || format!("field-notes {ix}"))
    .w_full()
    .min_w_0()
    .child(super::notes::notes_view(("notes", ix), value, self.state))
```

Source entry R03.1.

**CSV notes field** · `crates/vault-core/src/import.rs:542–543`

CSV notes become Notes fields.

```rust
("url", FieldKind::Url, resolve(&mapping.url, h)?),
("notes", FieldKind::Notes, resolve(&mapping.notes, h)?),
```

Source entry R03.1.

**Imported item storage** · `crates/vault-app/src/state/transfer.rs:412–416`

The application inserts the mapped items into the current vault.

```rust
let result = vault.edit(|v| {
    for item in items {
        v.insert(item, now);
    }
    Ok(())
```

Source entry R03.1.

**Imported Notes field** · `crates/vault-core/src/import.rs:935–940`

The 1PUX importer copies the supplier's note into the field displayed by item detail. CSV also maps a Notes column.

```rust
for (name, kind, value) in [
    ("url", FieldKind::Url, overview.url.as_str()),
    ("notes", FieldKind::Notes, details.notes_plain.as_str()),
] {
    if !value.is_empty() {
        push_field(&mut item, &mut names, budget, name, kind, value, None, now)?;
```

Source entry R04.1.

**Detail renderer** · `crates/vault-app/src/screens/main/notes.rs:64–65`

Displaying the Notes field invokes the reference rewriter synchronously.

```rust
let link_state = state.clone();
TextView::markdown(id, resolve_references(&hard_breaks(source)))
```

Source entry R04.1.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/screens/main/detail.rs:1034–1039`
- `crates/vault-core/src/import.rs:543`
- `crates/vault-core/src/import.rs:935–941`

<a id="finding-18"></a>

### Finding 18. A selected file can stall an attachment worker that holds the unlocked vault

**Medium severity** · **High confidence** · File type check precedes a blocking open (CWE-367)  
Rule `picked-file-blocking-open` · Source entries R02.11

A writer to a directory the user selects from can replace a checked file before it opens. The attachment or icon worker can then block while holding the unlocked vault, even after the app switches to its locked screen.

**Root cause**

The app separates path inspection from open. A replacement special file can block before a later descriptor check executes, leaving cleanup pending.

**Assessment**

- Severity — The affected operation and the live vault can remain unavailable until the worker returns or the process exits. Direct access to the retained key or plaintext was not established.
- Confidence — The attachment worker reopens the path in blocking mode after the regular-file check and takes ownership of the unlocked vault. Icons repeat this pattern. The CLI and QR preflight also perform blocking opens before validating the descriptor.

**Validation limits**

- A lower-trust actor needs write access to the chosen directory during the check/open interval. QR preflight stalls the QR worker only, and the CLI variant stalls its command.

**Suggested fix**

Open selected inputs once in nonblocking mode and validate type and size on the descriptor before moving session state into a worker. Apply no-follow semantics wherever the picker promises to reject symlinks.

**Regression tests from the checkpoint**

- Test replacement of the selected entry while an attachment or icon request is pending and verify timely rejection and lock cleanup.

#### Code evidence

**Initial selection checks path metadata** · `crates/vault-app/src/state/attachments.rs:384–388`

The directory entry is checked before work starts.

```rust
for path in paths {
    match std::fs::metadata(&path) {
        Ok(m) if m.is_file() && m.len() > MAX_ATTACHMENT_SIZE => too_large += 1,
        Ok(m) if m.is_file() => files.push((path.clone(), text::file_name(&path), m.len())),
        _ => not_files += 1,
```

**Worker takes ownership of vault** · `crates/vault-app/src/state/attachments.rs:405–411`

The session object moves away from the main lock handler.

```rust
let Some(mut vault) = self.take_vault() else {
    self.attachments.pending.clear();
    return;
};
let store = self.attach_store.clone();
let now = text::now_millis();
self.run_bg_cx(
```

**Worker opens the path again** · `crates/vault-app/src/state/attachments.rs:417–425`

A blocking open can stall before the reader obtains a descriptor.

```rust
for (path, name, size) in files {
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            failed.push((name, super::error_text(&e)));
            continue;
        }
    };
    match store.add(&mut vault, item, &name, &mut file, size, now) {
```

**Vault release waits for worker completion** · `crates/vault-app/src/state/attachments.rs:492–499`

Lock cleanup for the moved vault happens when work returns.

```rust
let saved = vault.is_dirty().then(|| vault.save());
let save_error = match outcome {
    Outcome::Locked => saved.and_then(|r| self.record_save(r)),
    _ => saved.and_then(Result::err).map(super::error_text),
};
// Dropping after a vault switch zeroizes the keys.
let lock = super::lock_vault(&mut vault);
self.report_lock(save_error.as_deref(), &lock);
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/attachments.rs:415–425`
- `crates/vault-app/src/state/icon_images.rs:612–616`
- `crates/vault-app/src/state/qr.rs:105–112`
- `crates/vault-cli/src/main.rs:894–898`

<a id="finding-19"></a>

### Finding 19. A sync-folder conflict backlog can stall locking and unlocking

**Medium severity** · **High confidence** · Unbounded conflict retention and retry work (CWE-400)  
Rule `sync-conflict-backlog` · Source entries R02.12

A writer to the sync folder can accumulate distinct conflict paths that the app processes during session transitions. A large backlog can stall lock or unlock even though ordinary watcher polling has a per-call work limit.

**Root cause**

The bounded polling queue limits incoming work per tick. The retry structures live across ticks and transfer all stored names synchronously through security-sensitive transitions.

**Assessment**

- Severity — Local vault availability and timely key release depend on the size of the backlog. The writer needs access to a monitored folder and does not need the vault key.
- Confidence — Unreadable names are retained without a fixed count bound. Lock deduplicates them using repeated vector searches before dropping the vault, and unlock synchronously retries all pending paths.

**Validation limits**

- Stall time depends on provider behavior, backlog size and hardware. No timing was measured.

**Suggested fix**

Deduplicate deferred paths using a bounded keyed set. Release sensitive state first and drain retries incrementally with a fixed budget.

**Regression tests from the checkpoint**

- Confirm that lock and unlock remain responsive with many distinct unreadable candidates and that retained retry state stays bounded.

#### Code evidence

**Unreadable conflicts are retained by path** · `crates/vault-sync/src/synced/reconcile.rs:855–862`

Unique untrusted names accumulate across polling cycles.

```rust
fn report_unreadable(&mut self, path: &Path, hash: [u8; 32]) {
    let key = package::path_key(path);
    let prev = self
        .unreadable_conflicts
        .insert(key, (path.to_owned(), hash));
    if prev.is_none_or(|(_, h)| h != hash) {
        tracing::info!(path = %path.display(), "conflict candidate cannot be used; left in place");
        self.emit(SyncEvent::UnreadableConflict(path.to_owned()));
```

**Lock walks a growing vector before release** · `crates/vault-sync/src/synced.rs:670–679`

Every pending path may require another linear duplicate check before the unlocked object is dropped.

```rust
for (key, path) in recheck {
    if !self
        .pending_conflicts
        .iter()
        .any(|p| package::path_key(p) == key)
    {
        self.pending_conflicts.push(path);
    }
}
self.unlocked = None;
```

**Unlock retries the entire pending set** · `crates/vault-sync/src/synced/reconcile.rs:920–922`

This work bypasses the poller's per-call candidate limit.

```rust
for path in std::mem::take(&mut self.pending_conflicts) {
    self.on_candidate_conflict(&path);
}
```

<a id="finding-20"></a>

### Finding 20. Manual backup can report success for a file the vault cannot reopen

**Medium severity** · **High confidence** · Unverified data counted as a recovery point (CWE-345)  
Rule `manual-backup-source-auth` · Source entries R02.13, R03.9

A writer to synchronized storage can leave a parseable but unusable primary. If the owner selects Back up now, the app can report success and count those bytes toward the automatic backup interval.

**Root cause**

The backup writer handles both known-good serialized vault bytes and unverified disk bytes. Manual backups enter the trusted scheduler state with only a syntax check.

**Assessment**

- Severity — A provider writer can influence the user's private recovery history and delay the next valid automatic snapshot. Existing good backups are still available where present.
- Confidence — The manual path checks that the file parses and snapshots the original bytes. It is recorded as this session's newest snapshot without enforcing UUID and authentication of its payload first.

**Validation limits**

- The user must request the backup while the affected primary is present. Existing good backups and normal restore authentication limit the damage; an unauthorized restore was not established.

**Suggested fix**

Authenticate a manual backup against the current vault identity before marking it usable. While locked, stage previously unverified bytes separately and verify them at unlock before counting them for retention or scheduling.

**Regression tests from the checkpoint**

- A parseable foreign or unauthentic primary must not be announced as a verified recovery point or suppress the next good automatic snapshot.

#### Code evidence

**Manual backup accepts structurally valid bytes** · `crates/vault-sync/src/synced.rs:1323–1328`

Parsing permits files that cannot be authenticated as the open vault.

```rust
pub fn backup_now(&mut self) -> Result<PathBuf, SyncError> {
    let read = self
        .read_parsed(&self.file)?
        .ok_or_else(|| not_found(&self.file))?;
    read.parsed?;
    self.snapshot(&read.bytes, SystemTime::now(), BackupKind::Snapshot)
```

**Locally written snapshot is recorded** · `crates/vault-sync/src/synced.rs:1028–1036`

The manual write is registered alongside verified locally created snapshots.

```rust
let dir = self.backups_vault_dir().ok_or(SyncError::NoBackupsDir)?;
let name = package::vault_name(&self.path);
let (path, durable) = backup::write_snapshot(&dir, &name, bytes, now, kind)?;
// L-27: our own file counts as validated (and for the hourly rule), whatever its header.
self.backup_checks
    .lock()
    .unwrap_or_else(PoisonError::into_inner)
    .wrote(&path, now, kind);
self.emit(SyncEvent::BackupTaken(path.clone()));
```

**Automatic scheduling trusts newest snapshot** · `crates/vault-sync/src/synced.rs:992–996`

The normal backup can be skipped while this snapshot is recent.

```rust
// Only validated, past snapshots of our own count (L-04).
let newest = backup::newest_snapshot(&dir, &self.expect(None), now);
if !backup::should_snapshot(newest, now) {
    return;
}
```

**User sees backup success** · `crates/vault-app/src/state/sync.rs:942–946`

The UI reports the successful byte copy as a backup.

```rust
match vault.backup_now() {
    Ok(path) => {
        let name = disk_name(&path);
        self.show_toast(format!("Backed up to {name}"), cx);
    }
```

#### Additional excerpts from contributing reviews

**Snapshot cache** · `crates/vault-sync/src/backup.rs:491–503`

The new copy is treated as header-validated and tracked as the newest.

```rust
let seen = Seen {
    stamp,
    verdict: Verdict::Header,
    fresh: Fresh::Unread,
};
self.seen.insert(path.to_owned(), seen);
if kind == BackupKind::Snapshot
    && self
        .own_newest
        .as_ref()
        .is_none_or(|(_, _, t)| taken_at >= *t)
{
    self.own_newest = Some((path.to_owned(), stamp, taken_at));
```

Source entry R03.9.

**Restore check** · `crates/vault-sync/src/synced.rs:1398–1405`

Restore verifies identity and rejects the mismatched file.

```rust
let bytes = read_package_entry_capped(backup)?;
let locked = LockedVault::parse(&bytes)?;
let (expected, found) = (self.locked.vault_id(), locked.vault_id());
if found != expected {
    return Err(SyncError::ForeignVault { expected, found });
}
let mut vault = locked.unlock(password)?;
vault.set_device_id(self.device_id);
```

Source entry R03.9.

<a id="finding-21"></a>

### Finding 21. Conflict files can stall the desktop during unlock

**Medium severity** · **High confidence** · Unbounded queued work (CWE-400)  
Rule `unbounded-conflict-backlog` · Source entries R03.6

A writer to a synchronized vault folder can leave many distinct conflict files for a locked client. After parsing and a plaintext vault-ID comparison, the client retains paths in a list without a configured limit. It repeatedly scans that list and processes the whole backlog before unlock returns. This consumes client resources even when the genuine primary remains intact.

**Assessment**

- Severity — One desktop can lose timely access to its vault. The writer needs access to a monitored location, a matching vault ID and enough files for the client to observe them. Delay depends on the backlog and filesystem.
- Confidence — Independent baseline and sync reviews identified the same secondary queue. Source tracing confirms its admission, search and drain bypass the watcher’s fixed per-poll work budget.

**Validation limits**

- The delay and memory use were not measured. This issue concerns availability of the desktop and does not provide decryption rights.

**Suggested fix**

Apply a bound and efficient deduplication to the locked queue. Resume remaining work incrementally after the unlocked UI becomes usable.

**Suggested regression tests added for this handoff**

- Use an in-memory conflict provider with a configurable queue limit. Feed repeated and distinct synthetic entries. Assert that pending state stays within the limit and that the unlock callback returns before the backlog is drained.
- Advance the scheduler one batch at a time. Verify progress through deferred work and that valid pending conflicts remain recoverable.

#### Code evidence

**Deferred queue** · `crates/vault-sync/src/synced/reconcile.rs:713–720`

Each new path requires a linear search through a growing list.

```rust
if self.unlocked.is_none() {
    if !self
        .pending_conflicts
        .iter()
        .any(|p| package::path_key(p) == key)
    {
        self.pending_conflicts.push(path.to_owned());
    }
```

**Admission check** · `crates/vault-sync/src/synced/reconcile.rs:706–709`

The plaintext ID is checked before work is queued.

```rust
if theirs.vault_id() != self.locked.vault_id() {
    tracing::info!(path = %path.display(), "a different vault sits beside ours");
    self.report_sibling_once(path, hash, SiblingReport::Foreign, SyncEvent::ForeignVault);
    return None;
```

**Unlock processing** · `crates/vault-sync/src/synced/reconcile.rs:920–922`

All deferred paths are processed in one loop.

```rust
for path in std::mem::take(&mut self.pending_conflicts) {
    self.on_candidate_conflict(&path);
}
```

**Unlock entry point** · `crates/vault-sync/src/synced.rs:561–564`

The unlock procedure invokes the drain before returning.

```rust
// Stale tmp cleanup runs only while unlocked (03 §1.1 "never while locked").
self.prune_stale_tmp(SystemTime::now() + self.prune_clock_offset);
self.after_unlock();
// Unlocked over a primary that is gone: what we just opened is the only copy.
```

**Separate watcher limits** · `crates/vault-sync/src/watch.rs:40–43`

The watcher ordinarily limits queue size and work per poll.

```rust
pub(crate) const MAX_PENDING_CANDIDATES: usize = 256;
/// Most conflict candidates one `poll` processes; the rest stay queued for the next one, so
/// the caller's thread is never held for long by a directory full of candidates.
pub(crate) const CANDIDATES_PER_POLL: usize = 8;
```

<a id="finding-23"></a>

### Finding 23. Replacing an open package directory can redirect autosave outside the sync folder

**Medium severity** · **High confidence** · Improper resolution of a substituted directory link (CWE-59)  
Rule `unbound-package-directory` · Source entries R03.11, R04.3

The sync client keeps the selected package pathname and later resolves its primary through that name. A writer who can replace the package in its parent with a directory symlink can redirect the unlocked app’s save to an app-writable local directory. It can create an encrypted vault.bin or replace an unrelated, unparseable regular file of that name.

**Assessment**

- Severity — This crosses from write access in the synchronization folder to a fixed-name write in another local directory. The provider or filesystem must deliver the link, the app must have write access there, and the session must be unlocked.
- Confidence — Verified the persistent directory substitution against initial open, reconciliation, save mode and publication. A new target can stay in place throughout both leaf checks, so those checks do not bind the save to the original directory.

**Validation limits**

- No live provider was tested. The evidence supports a constrained filename and encrypted output; it does not demonstrate arbitrary content writes or disclosure of plaintext.

**Suggested fix**

Keep a handle to the original package directory and perform package access relative to it. Require explicit user selection before writing through a replacement directory.

**Regression tests recovered from contributing reviews**

- Check that replacing the package directory during an open session cannot create a lock or primary file in a second directory.

#### Code evidence

**Package selection** · `crates/vault-sync/src/synced.rs:344–352`

The initial directory check produces a primary pathname.

```rust
match fs::metadata(path) {
    Ok(m) if m.is_dir() => {}
    Ok(_) => return Err(SyncError::NotAPackage(path.to_owned())),
    Err(e) if e.kind() == ErrorKind::NotFound => {
        return Err(SyncError::NoVault(path.to_owned()));
    }
    Err(e) => return Err(SyncError::io(path, e)),
}
let file = package::vault_file(path);
```

**Missing primary** · `crates/vault-sync/src/synced/reconcile.rs:284–289`

The reconciler schedules recovery when no primary is present.

```rust
Err(e) if e.kind() == ErrorKind::NotFound => {
    // Deleted (or a provider's delete-then-create). Nothing to merge, but our
    // in-memory copy is now the only one: make sure it gets written.
    tracing::debug!(path = %self.file.display(), "primary missing");
    self.note_primary_missing();
    return Ok(None);
```

**Corruption and foreign-vault branches** · `crates/vault-sync/src/synced/reconcile.rs:349–357`

An unparseable regular file is treated as corruption; recognized foreign vaults are protected.

```rust
Err(e) => {
    tracing::warn!(error = %e, "primary is unreadable; keeping in-memory state");
    self.mark_corrupt();
    None
}
Ok(v) if v.vault_id() != self.locked.vault_id() => {
    tracing::warn!(path = %self.file.display(), "primary now holds a different vault");
    self.emit(SyncEvent::ForeignVault);
    self.set_save_blocked(SaveBlocked::ForeignVault);
```

**Target selection** · `crates/vault-sync/src/synced.rs:850–858`

The create or replace mode depends on the leaf seen through the path.

```rust
// A primary that went missing is recreated without replacing: if a peer's file lands
// meanwhile, `AlreadyExists` leaves us dirty and the next save merges it instead.
let mode = if self.primary_missing {
    Mode::NoReplace
} else {
    // Always set by the pre-write read when the primary exists; fail closed if not.
    Mode::ReplaceIf(
        self.primary_seen
            .ok_or_else(|| SyncError::PrimaryChangedDuringSave(self.file.clone()))?,
```

**Publication** · `crates/vault-sync/src/atomic.rs:292–302`

The final leaf check and rename use the same path without pinning its parent.

```rust
if let Mode::ReplaceIf(expected) = mode
    && !expected.still_at(path)
{
    tracing::warn!(path = %path.display(), "target changed since it was read; not replacing it");
    return Err(SyncError::PrimaryChangedDuringSave(path.to_owned()));
}

match mode {
    Mode::Replace | Mode::ReplaceIf(_) => {
        fs::rename(&tmp, path).map_err(|e| SyncError::io(path, e))?;
        guard.defuse();
```

#### Additional excerpts from contributing reviews

**Retained package location** · `crates/vault-sync/src/synced.rs:373–375`

The open session stores the package and primary locations as paths.

```rust
Ok(Self {
    path: path.to_owned(),
    file,
```

Source entry R04.3.

**Save takes the package lock** · `crates/vault-sync/src/synced.rs:785–788`

The later save resolves the package path again to create or open its lock.

```rust
let _lock = if self.dirty {
    self.ensure_primary_downloaded()?;
    Some(PackageLock::exclusive(&self.path)?)
} else {
```

Source entry R04.3.

**Primary write destination** · `crates/vault-sync/src/synced.rs:964–966`

The atomic writer receives the retained pathname and resolves its parent again.

```rust
fn write(&mut self, bytes: &[u8], mode: Mode) -> Result<Result<(), SyncError>, SyncError> {
    check_vault_size(bytes)?;
    let written = write_atomic_stat(&self.file, bytes, mode)?;
```

Source entry R04.3.

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/synced.rs:369–375`
- `crates/vault-sync/src/synced/reconcile.rs:282–289`
- `crates/vault-sync/src/lock.rs:293–301`
- `crates/vault-sync/src/atomic.rs:299–309`

<a id="finding-24"></a>

### Finding 24. Copying a card number in the editor bypasses clipboard protection

**Medium severity** · **High confidence** · Sensitive data exposure via unprotected clipboard (CWE-200)  
Rule `sensitive-data-on-general-clipboard` · Source entries R03.13, R04.9

A card number is protected in the item detail view, but the editor treats its Text field as ordinary input. Copying or cutting the selected number in the editor can leave the full value on the general clipboard, where a clipboard manager can retain it or a paired device can receive it. The app does not track that copy for expiry or lock cleanup.

**Assessment**

- Severity — This can expose one sensitive payment-card number per copy. The user must copy or cut it in the editor; downstream disclosure depends on the clipboard environment.
- Confidence — Compared normal input selection and copy-action installation with the read-view rule and change-count-based cleanup. The plain Text value bypasses the protected path before any clear timer is scheduled.

**Validation limits**

- No real clipboard manager or paired device was tested. The dedicated detail-view copy action uses the protected path.

**Suggested fix**

Use the same item-aware card-number classification for edit mode and route its copy and cut actions through the concealed, current-host-only clipboard with timed clearing.

**Regression tests recovered from contributing reviews**

- Check keyboard copy from the card number field against the platform clipboard and expiry policy.
- Check that field selection copy, cut and the explicit Copy button apply the same privacy policy.

#### Code evidence

**Clipboard routing decision** · `crates/vault-app/src/screens/main/editor.rs:1182–1186`

Only field kinds marked sensitive get the protected copy handler.

```rust
// A revealed secret copies through the concealed, auto-clearing pasteboard path.
let sensitive_input = match &row.value {
    ValueInput::Line(input) if field.kind.is_sensitive() => Some(input.clone()),
    _ => None,
};
```

**Editor input** · `crates/vault-app/src/screens/main/editor.rs:819–825`

A card number stored as Text uses a regular input.

```rust
kind => {
    let input = if kind.is_sensitive() {
        ui::password_input(value_placeholder(kind), window, cx)
    } else {
        ui::text_input(value_placeholder(kind), window, cx)
    };
    ui::set_input(&input, current, window, cx);
```

**Card number identification** · `crates/vault-app/src/listing.rs:214–220`

The read view classifies it from the item and field together.

```rust
/// A card's number field: the field named `number` (any case) of a `card`-tagged item,
/// masked as `•••• 4242` until revealed (main detail and the backup viewer share this
/// rule).
pub fn is_card_number(item: &Item, field: &Field) -> bool {
    field.kind != FieldKind::Section
        && field.name.eq_ignore_ascii_case("number")
        && crate::templates::is_card(item)
```

**Imported card number** · `crates/vault-core/src/import.rs:861`

The native import maps the payment card number to a Text field.

```rust
"creditCardNumber" => ("number".to_owned(), FieldKind::Text, text(v)),
```

**Toolkit default** · `crates/vault-app/src/ui.rs:307–315`

The normal input copy uses the ordinary system clipboard.

```rust
/// Copy and Cut out of a sensitive input never take the toolkit's path.
///
/// gpui-component refuses them only while the input is masked; once revealed, ⌘C/⌘X go
/// straight to `cx.write_to_clipboard`: a plain, syncable entry with no auto-clear. Put
/// this on a container whose focusable descendants are all sensitive inputs: both actions
/// are captured on the way down and dropped. See [`route_input_copy`] to copy instead.
pub fn refuse_plain_copy<E: gpui::InteractiveElement>(el: E) -> E {
    el.capture_action(|_: &gpui_component::input::Copy, _, cx| cx.stop_propagation())
        .capture_action(|_: &gpui_component::input::Cut, _, cx| cx.stop_propagation())
```

**Lock cleanup** · `crates/vault-app/src/clipboard.rs:76–80`

Cleanup requires the change count from an application-tracked concealed write.

```rust
/// Clears the pasteboard if nobody wrote to it since our copy. Called on lock.
pub fn clear_if_ours(&mut self) {
    if let Some(cc) = self.ours.take() {
        self.board.clear_if_unchanged(cc);
    }
```

#### Additional excerpts from contributing reviews

**Card template field types** · `crates/vault-app/src/templates.rs:76–80`

The card number uses an ordinary text field, so this path can carry private financial data.

```rust
Template::Card => &[
    ("Number", FieldKind::Text),
    ("Expiry", FieldKind::MonthYear),
    ("CVV", FieldKind::Pin),
    ("Name", FieldKind::Text),
```

Source entry R04.9.

**Conditional copy interceptor** · `crates/vault-app/src/screens/main/editor.rs:1199–1205`

Other value widgets receive their ordinary Copy/Cut behavior.

```rust
.when_some(sensitive_input, |d, input| {
    let state = self.state.clone();
    ui::route_input_copy(d, &input, move |value, _, cx| {
        state.update(cx, |s, cx| s.copy_secret(value, cx));
    })
})
.children(value),
```

Source entry R04.9.

**Default toolkit behavior** · `crates/vault-app/src/ui.rs:307–312`

The implementation documents that the toolkit's ordinary unmasked input writes plain, syncable text without an expiry.

```rust
/// Copy and Cut out of a sensitive input never take the toolkit's path.
///
/// gpui-component refuses them only while the input is masked; once revealed, ⌘C/⌘X go
/// straight to `cx.write_to_clipboard`: a plain, syncable entry with no auto-clear. Put
/// this on a container whose focusable descendants are all sensitive inputs: both actions
/// are captured on the way down and dropped. See [`route_input_copy`] to copy instead.
```

Source entry R04.9.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/screens/main/editor.rs:1182–1205`
- `crates/vault-app/src/templates.rs:75–80`
- `crates/vault-app/src/state/session.rs:349–361`

<a id="finding-26"></a>

### Finding 26. A changed attachment path can hang a vault operation after the file check

**Medium severity** · **High confidence** · File type check separated from file open (CWE-367)  
Rule `attachment-input-toctou` · Source entries R03.17

The desktop and CLI check the selected attachment pathname for a regular file, then reopen it later with a blocking call. A writer to the source directory can change what that name resolves to during the interval. A blocking special file can hold the attachment operation indefinitely. The desktop worker owns the unlocked vault until the operation returns.

**Assessment**

- Severity — One client’s vault operation can stall until the input unblocks or the process is restarted. The user must add an attachment from a directory another party can modify on a filesystem that supports special files.
- Confidence — Traced the desktop and CLI checks through their separate open calls. A blocked open occurs before the sealer can enforce length. The safe open-and-fstat pattern already exists in crates/vault-sync/src/synced.rs:1794-1807.

**Validation limits**

- No special file was created or opened during review. A remote party only able to supply a static regular file lacks the required path-replacement capability.

**Suggested fix**

Open the input once using nonblocking flags, verify type and size with metadata from that handle, and pass that same handle to the sealer. Reuse the regular-file checks already implemented in the bounded reader.

**Suggested regression tests added for this handoff**

- Use a fake file opener to supply a regular-file handle while its path later resolves to a different object. Verify that sealing reads only the validated handle and never opens the path a second time.
- Supply a nonregular handle and an oversized regular file. Both should be rejected promptly, release the worker, and permit a subsequent desktop lock and a normal attachment import.

#### Code evidence

**Desktop pathname check** · `crates/vault-app/src/state/attachments.rs:384–389`

Only the path, name and earlier length are retained.

```rust
for path in paths {
    match std::fs::metadata(&path) {
        Ok(m) if m.is_file() && m.len() > MAX_ATTACHMENT_SIZE => too_large += 1,
        Ok(m) if m.is_file() => files.push((path.clone(), text::file_name(&path), m.len())),
        _ => not_files += 1,
    }
```

**Session ownership** · `crates/vault-app/src/state/attachments.rs:405–411`

The app moves the vault into a background task.

```rust
let Some(mut vault) = self.take_vault() else {
    self.attachments.pending.clear();
    return;
};
let store = self.attach_store.clone();
let now = text::now_millis();
self.run_bg_cx(
```

**Desktop blocking open** · `crates/vault-app/src/state/attachments.rs:417–425`

The worker reopens the path without binding it to the checked file.

```rust
for (path, name, size) in files {
    let mut file = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) => {
            failed.push((name, super::error_text(&e)));
            continue;
        }
    };
    match store.add(&mut vault, item, &name, &mut file, size, now) {
```

**CLI pathname check** · `crates/vault-cli/src/main.rs:881–887`

The CLI validates type and size before opening the vault.

```rust
AttachCmd::Add { item, path: src } => {
    let meta = fs::metadata(src).with_context(|| format!("reading {}", src.display()))?;
    if !meta.is_file() {
        bail!("{} is not a regular file", src.display());
    }
    if meta.len() > MAX_ATTACHMENT_SIZE {
        bail!("file is larger than 100 MB");
```

**CLI blocking open** · `crates/vault-cli/src/main.rs:894–899`

The CLI uses the earlier length with the newly opened input.

```rust
let mut sv = open_synced(&path, &pw)?;
let item = synced_item(&sv, item)?;
let file = fs::File::open(src).with_context(|| format!("opening {}", src.display()))?;
let id = sv
    .add_attachment(item, &name, file, meta.len(), now_millis())
    .map_err(sync_err)?;
```

**Completion-dependent availability** · `crates/vault-app/src/state.rs:1542–1551`

The desktop busy state for the session clears when its worker returns.

```rust
let outcome = if epoch != this.epoch {
    Outcome::Closed
} else if lock_gen != this.lock_gen {
    Outcome::Locked
} else {
    Outcome::Fresh
};
if outcome != Outcome::Closed {
    this.busy = None;
}
```

<a id="finding-29"></a>

### Finding 29. A card field named Number can reveal a reusable one-time-password seed or a complete PIN

**Medium severity** · **High confidence** · Sensitive field masking (CWE-200)  
Rule `sensitive-field-display` · Source entries R05.1, R07.2, R08.2

On a card, a custom one-time-password field named `Number` displays its stored seed when the owner holds Option in read mode or uses the row’s reveal button. A four-digit PIN with the same label can appear in full in the list, detail and default CLI output.

**Root cause**

A 1PUX section field retains both its label and its TOTP type, and the editor also permits custom names. `is_card_number` accepts every non-section field with the matching name on a card. In the shared detail view this selects raw-value reveal before the TOTP renderer. List subtitles and default CLI formatting similarly give a four-digit protected PIN the same partial mask as a payment card number.

**Assessment**

- Severity — An observer of an affected item can retain one reusable second factor or PIN. The field type, label and card classification must coincide. Viewing the full seed also requires reveal. The evidence does not establish access to a first factor.
- Confidence — The importer and editor preserve independent field names and kinds. The desktop and CLI select card formatting before checking sensitivity. The built-in card template uses an ordinary text field.

**Validation limits**

- specs/05-ui.md:66 defines broad card-number formatting while line 95 explicitly promises that Option never reveals a TOTP seed. The ordinary card template uses Text for Number. The copy action for TOTP still derives a code.
- Exposure requires an observer of displayed output or a reader of captured CLI output. No real credentials or runtime screen capture were used.

**Suggested fix**

Apply TOTP, PIN, password and unknown-kind rules before card-number formatting. Restrict last-four formatting to the intended card-number field in desktop and CLI output.

**Regression tests from the checkpoint**

- Check main, item-window and backup details with a TOTP field named Number under Option and row reveal.
- Check four-digit PINs in list subtitles, details and default CLI output, and preserve last-four formatting for an ordinary card number.

#### Code evidence

**Importer keeps the custom TOTP label** · `crates/vault-core/src/import.rs:844–846`

A source field can retain both its label and its TOTP type.

```rust
let (name, kind, val) = match key.as_str() {
    "concealed" => (name.to_owned(), FieldKind::Password, text(v)),
    "totp" => (name.to_owned(), FieldKind::Totp, text(v)),
```

**Card field selection** · `crates/vault-app/src/listing.rs:217–221`

The test checks the label and card classification and excludes only section headings.

```rust
pub fn is_card_number(item: &Item, field: &Field) -> bool {
    field.kind != FieldKind::Section
        && field.name.eq_ignore_ascii_case("number")
        && crate::templates::is_card(item)
}
```

**Read-mode reveal state** · `crates/vault-app/src/screens/main/detail.rs:965–968`

Option and the reveal toggle both control display of the stored field value.

```rust
let revealed = self.revealed.contains(&field.id);
let shown_plain = revealed || self.peek;
let value = field.value.expose_secret();
let card_number = crate::listing::is_card_number(item, field);
```

**Card display precedes TOTP rendering** · `crates/vault-app/src/screens/main/detail.rs:983–993`

This branch writes the stored value directly to the view when revealed.

```rust
let shown: AnyElement = match field.kind {
    _ if card_number => {
        buttons.push(
            reveal_button(ix, field.id, revealed, "card number", &self.actions)
                .into_any_element(),
        );
        if shown_plain {
            mono(value.to_string(), cx).into_any_element()
        } else {
            mono(text::mask_card(value), cx).into_any_element()
        }
```

**List subtitle uses last four** · `crates/vault-app/src/listing.rs:192–198`

A selected PIN contributes its last four digits to the visible card subtitle.

```rust
if let Some(last4) = item
    .fields
    .iter()
    .find(|f| is_card_number(item, f))
    .and_then(|f| text::last4(f.value.expose_secret()))
{
    return format!("•••• {last4}");
```

**CLI selects the label before sensitivity** · `crates/vault-cli/src/main.rs:621–623`

The CLI selects the card-number path by tag and name before its sensitive-kind fallback at line 642.

```rust
if f.name.eq_ignore_ascii_case("number")
    && item.tags.iter().any(|t| t.eq_ignore_ascii_case("card"))
{
```

**CLI prints a four-digit suffix** · `crates/vault-cli/src/main.rs:632–637`

For a four-digit PIN these are all of its digits.

```rust
last4.reverse();
if last4.len() == 4 && last4.iter().all(char::is_ascii_digit) {
    let last4 = sanitize_line(&last4.iter().collect::<String>());
    return format!(
        "\u{2022}\u{2022}\u{2022}\u{2022} \u{2022}\u{2022}\u{2022}\u{2022} \u{2022}\u{2022}\u{2022}\u{2022} {last4}"
    );
```

**Ordinary TOTP renderer** · `crates/vault-app/src/screens/main/detail.rs:1017`

TOTP fields normally use the rotating-code renderer rather than rendering their stored value.

```rust
FieldKind::Totp => self.render_totp(ix, field, now, cx),
```

#### Additional excerpts from contributing reviews

**Last-four extraction** · `crates/vault-app/src/text.rs:75–78`

The final four ASCII digits are the entire value of a four-digit PIN.

```rust
pub fn last4(number: &str) -> Option<String> {
    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
    (digits.len() >= 4).then(|| digits[digits.len() - 4..].iter().collect())
}
```

Source entry R07.2.

**Unrevealed CLI output** · `crates/vault-cli/src/main.rs:632–636`

The CLI returns visible digits from its card branch before reaching the sensitivity guard.

```rust
last4.reverse();
if last4.len() == 4 && last4.iter().all(char::is_ascii_digit) {
    let last4 = sanitize_line(&last4.iter().collect::<String>());
    return format!(
        "\u{2022}\u{2022}\u{2022}\u{2022} \u{2022}\u{2022}\u{2022}\u{2022} \u{2022}\u{2022}\u{2022}\u{2022} {last4}"
```

Source entry R07.2.

**Explicit sensitive kinds** · `crates/vault-core/src/item.rs:112–116`

The core classifies PIN, password, TOTP and unknown field kinds as sensitive.

```rust
pub fn is_sensitive(self) -> bool {
    matches!(
        self,
        FieldKind::Password | FieldKind::Pin | FieldKind::Totp | FieldKind::Other
    )
```

Source entry R07.2.

**The mask includes four digits** · `crates/vault-app/src/text.rs:75–77`

A four-digit PIN is represented in full.

```rust
pub fn last4(number: &str) -> Option<String> {
    let digits: Vec<char> = number.chars().filter(char::is_ascii_digit).collect();
    (digits.len() >= 4).then(|| digits[digits.len() - 4..].iter().collect())
```

Source entry R08.2.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/screens/main/detail.rs:983–992`
- `crates/vault-app/src/listing.rs:217–220`
- `crates/vault-cli/src/main.rs:621–633`
- `crates/vault-cli/src/main.rs:621–636`

<a id="finding-30"></a>

### Finding 30. Lock leaves an unsubmitted master password usable on the unlock screen

**Medium severity** · **High confidence** · Credential retention after lock (CWE-226)  
Rule `credential-retention-on-lock` · Source entries R05.2

If the owner types the complete master password and invokes Lock before submitting it, the password remains in the existing unlock form. Someone who later has access to that macOS session can open the vault by submitting the form.

**Root cause**

The unlock view owns a masked input independently of the vault session. Command-L and enabled system-lock notifications advance the application's lock generation. An already visible unlock view stays mounted. Its observer clears the password for key-replacement transitions, and its normal entry and exit hooks only run as screens change. The submit handler can therefore retrieve the earlier credential.

**Assessment**

- Severity — The retained credential opens the affected vault. This requires a complete, unsubmitted password, another lock event while the unlock form is already visible, and later access to the same usable desktop session.
- Confidence — The lock generation changes, but the root clears the password on a screen transition and the form observes a different state change. Submission retrieves the retained field and passes it to normal password verification.

**Validation limits**

- The password must already be correct and complete. macOS independently controls access following sleep, screen lock and user switching.
- The product excludes physical access to an unlocked session from its general threat model. This finding concerns a vault that the application already displays as locked and a new explicit app-lock event. No OS authentication bypass was established.

**Suggested fix**

Have the unlock view observe every change to `lock_gen` and clear its password input, including when it stays on the unlock screen.

**Regression tests from the checkpoint**

- Issue Lock with a completed but unsubmitted password on the unlock screen. Verify that pressing Enter cannot start authentication.
- Cover both the keyboard shortcut and an enabled system-lock signal while the form is already visible.

#### Code evidence

**Global Lock handler** · `crates/vault-app/src/actions.rs:419–421`

The registered shortcut invokes the state lock operation regardless of the current form.

```rust
/// Global action handlers. Each runs when no focused element handled the action.
pub fn register(state: &Entity<AppState>, cx: &mut App) {
    on::<Lock>(state, cx, |s, cx| s.lock(cx));
```

**System events also call Lock** · `crates/vault-app/src/autolock.rs:132–136`

Enabled sleep, screen lock and user-switch notifications reach the same operation.

```rust
Signal::ScreenLocked | Signal::WillSleep | Signal::UserSwitched
    if state.settings.lock_on_sleep =>
{
    state.lock(cx);
}
```

**Lock generation changes** · `crates/vault-app/src/state.rs:1683`

The session exposes an observable generation that could invalidate pre-lock input.

```rust
self.lock_gen = self.lock_gen.wrapping_add(1);
```

**Existing unlock screen stays mounted** · `crates/vault-app/src/state.rs:1740–1743`

Only Main is switched to Unlock. An already visible unlock form remains on the same screen.

```rust
if self.screen == Screen::Main {
    self.screen = Screen::Unlock;
}
cx.notify();
```

**Root gates normal view clearing** · `crates/vault-app/src/root.rs:218–224`

The root invokes lifecycle hooks on a screen change.

```rust
if screen != this.screen {
    let was_unlock = this.screen == Screen::Unlock;
    if this.screen == Screen::Unlock {
        this.unlock.update(cx, |u, cx| u.disappear(window, cx));
    }
    this.screen = screen;
    this.appear(window, cx);
```

**Unlock observer clears on key replacement** · `crates/vault-app/src/screens/unlock.rs:77–85`

The observed reset compares key-replacement state and does not check the lock generation.

```rust
let (finishing_key, on_screen) = {
    let s = state.read(cx);
    (finishing_key(s), s.screen == Screen::Unlock)
};
if finishing_key != this.was_finishing_key {
    this.was_finishing_key = finishing_key;
    ui::clear_input(&this.password, window, cx);
    if !finishing_key && on_screen {
        ui::focus_input(&this.password, window, cx);
```

**Submit consumes any retained input** · `crates/vault-app/src/screens/unlock.rs:168–174`

If nonempty and the application is idle, the retained value is read and supplied to authentication.

```rust
fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
    if self.state.read(cx).busy.is_some() || ui::input_is_empty(&self.password, cx) {
        return;
    }
    let password = ui::input_secret(&self.password, cx);
    ui::clear_input(&self.password, window, cx);
    self.state.update(cx, |s, cx| s.unlock(password, cx));
```

**Credential reaches vault verification** · `crates/vault-app/src/state.rs:1371–1372`

The retained value is used as the master password.

```rust
move || {
    let result = vault.unlock(&password);
```

**Screen entry clears the field** · `crates/vault-app/src/screens/unlock.rs:155–158`

Normal transitions already perform the required field clearing.

```rust
/// Called by the root view whenever the screen becomes visible.
pub fn appear(&mut self, window: &mut Window, cx: &mut Context<Self>) {
    ui::clear_input(&self.password, window, cx);
    ui::focus_input(&self.password, window, cx);
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/screens/unlock.rs:74–84`

<a id="finding-31"></a>

### Finding 31. A stalled CSV transfer can delay desktop vault locking and clipboard expiry

**Medium severity** · **High confidence** · Blocking I/O on the security-event thread (CWE-400)  
Rule `blocking-file-io-delays-security-timers` · Source entries R05.3

Desktop CSV import reads the selected file on the UI thread, and CSV export writes and syncs its destination on that same thread. A stalled mounted share can therefore keep the application from processing lock notifications or clearing a previously copied credential at its deadline.

**Root cause**

The file picker schedules a foreground state update which calls the CSV importer. The importer reads a bounded regular file synchronously, and completion depends on filesystem response time. CSV export likewise calls a synchronous writer that waits for the destination to flush. Lock notifications, idle polling and clipboard expiry must update the same foreground state.

**Assessment**

- Severity — A storage provider serving a user-selected file can delay the app’s privacy controls on one device. The extended clipboard exposure matters when a credential has already been copied. Disclosure would require a separate reader with access to the local pasteboard.
- Confidence — Both CSV paths perform synchronous filesystem operations inside foreground state updates. The lock and clipboard callbacks require foreground state access. The delay depends on the selected filesystem and was not timed.

**Validation limits**

- Requires the user to select a slow or unresponsive source or destination. No maximum delay, disclosure or remote compromise was measured.
- macOS screen locking continues independently. Holding up the app does not give the storage operator access to the clipboard.

**Suggested fix**

Move CSV reads, parsing, writes and syncs off the foreground executor. Bind results to the initiating vault session and discard stale completions, following the 1PUX import pattern.

**Regression tests from the checkpoint**

- Pause a CSV read or destination flush using a test I/O abstraction and verify that lock and clipboard-expiry callbacks still run.
- Complete an import after lock or vault switch and verify it cannot modify the new session.

#### Code evidence

**CSV selection enters foreground state** · `crates/vault-app/src/state/transfer.rs:253–259`

The selected path is passed to the importer inside the state update.

```rust
let task = ui::pick_path(false, "Import", cx);
cx.spawn(async move |this, cx| {
    if let Some(path) = task.await {
        this.update(cx, |s, cx| {
            if s.panel_session() == session {
                s.import_csv_from(&path, cx);
            }
```

**Importer reads synchronously** · `crates/vault-app/src/state/transfer.rs:277–278`

The foreground operation waits for all file bytes before continuing.

```rust
let bytes = match read_capped(path, MAX_IMPORT_FILE_SIZE) {
    Ok(mut b) => SecretVec::new(std::mem::take(&mut *b)),
```

**Regular-file reads use blocking I/O** · `crates/vault-sync/src/synced.rs:1805–1807`

The nonblocking open flag is cleared before the capped read.

```rust
let flags = fcntl_getfl(&file)?;
fcntl_setfl(&file, flags.difference(OFlags::NONBLOCK))?;
read_handle_capped(&mut file, &meta, cap)
```

**Read limits bytes** · `crates/vault-sync/src/synced.rs:1824–1826`

This stops oversized files but still waits for the filesystem.

```rust
file.by_ref()
    .take(cap.saturating_add(1))
    .read_to_end(&mut bytes)?;
```

**CSV export calls the writer** · `crates/vault-app/src/state/transfer.rs:229–232`

The confirmed export writes the user's selected destination within the current foreground call.

```rust
let bytes = export_csv(vault);
// Before the temp exists, so a crash mid-write is swept at the next start (I-20).
self.remember_plain_dir(path);
match write_private(path, &bytes.0) {
```

**Exporter flushes the file** · `crates/vault-app/src/state/transfer.rs:84–86`

Writing and syncing can also wait for a remote mount.

```rust
file.set_permissions(Permissions::from_mode(0o600))?;
file.write_all(bytes)?;
file.sync_all()
```

**Lock event requires foreground state** · `crates/vault-app/src/autolock.rs:127–135`

System signals call the application lock only when their foreground update can run.

```rust
cx.spawn(async move |cx| {
    while let Some(signal) = rx.next().await {
        let alive = weak.update(cx, |state, cx| match signal {
            // One setting covers all three triggers (05 §2.5 "lock on sleep/screen
            // lock"; user switch added under the same toggle).
            Signal::ScreenLocked | Signal::WillSleep | Signal::UserSwitched
                if state.settings.lock_on_sleep =>
            {
                state.lock(cx);
```

**Clipboard expiry needs a foreground update** · `crates/vault-app/src/state/session.rs:398–402`

A timer becoming due is insufficient to erase clipboard data until this state update runs.

```rust
self.set_clipboard_deadline(generation, ttl);
self.clipboard_clear = Some(cx.spawn(async move |this, cx| {
    cx.background_executor().timer(ttl).await;
    this.update(cx, |this, _| this.clipboard_timer_fired(generation))
        .ok();
```

**1PUX verifies the session on return** · `crates/vault-app/src/state/transfer.rs:364–370`

The adjacent importer checks its background operation's outcome before committing data.

```rust
move |s, result, outcome, cx| {
    if outcome != Outcome::Fresh || !s.main_active() {
        return;
    }
    match result {
        Ok(items) => {
            s.insert_imported(items, now, cx);
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/transfer.rs:85–86`

<a id="finding-32"></a>

### Finding 32. A second payment-card number in a 1Password import can appear in full

**Medium severity** · **High confidence** · Sensitive information displayed without concealment (CWE-200)  
Rule `sensitive-data-exposure` · Source entries R06.1, R07.3

When a 1PUX card item has multiple card-number fields, the importer assigns a suffix to the later field and stores it as ordinary text. Opening the item in the desktop app or printing it with the default CLI output exposes that entire number. A reader of the screen or captured output can see it without a reveal action.

**Root cause**

Import converts an explicitly typed payment-card number into a text field called `number`. Per-item field-name deduplication can change that name before storage. Both output paths use the exact name to recover the sensitivity information that import discarded.

**Assessment**

- Severity — Exposure is limited to the affected number on an imported item and requires access to the resulting display or output. The stored vault remains encrypted.
- Confidence — The importer, renaming rule, desktop renderer and CLI fallback all operate on the same field name and kind. The behavior was verified in source.

**Validation limits**

- No runtime display or captured terminal output was inspected. A reader of the plaintext output is required for disclosure to a third party.

**Suggested fix**

Preserve card-number sensitivity independently of the generated field name. Use that metadata in both renderers, including when names collide or are edited.

**Regression tests from the checkpoint**

- Import a card with two synthetic card-number fields. Verify both values are concealed in the desktop view and in default CLI output while explicit reveal still works.

**Additional source-review check**

Check ordinary desktop and CLI output after importing a typed card number on a non-card item and after importing two typed numbers on one card.

#### Code evidence

**Typed card input** · `crates/vault-core/src/import.rs:861`

The converter recognizes a card number and keeps its sensitivity only in the display name.

```rust
"creditCardNumber" => ("number".to_owned(), FieldKind::Text, text(v)),
```

**Name collision handling** · `crates/vault-core/src/import.rs:767–773`

The importer assigns a suffix when another field has already claimed the name.

```rust
let n = self.next_suffix.entry(name.to_owned()).or_insert(2);
loop {
    let candidate = format!("{name} ({n})");
    *n += 1;
    if self.used.insert(candidate.clone()) {
        return candidate;
    }
```

**Stored field identity** · `crates/vault-core/src/import.rs:792–796`

The final field retains its generic text kind alongside the new name.

```rust
budget.charge_field(name, value, section, item.fields.len())?;
let kind = mask_secret(kind, name, value);
let name = names.claim(name);
let mut f = Field::new(name, kind, SecretString::new(value.to_owned()), now);
f.section = section.map(str::to_owned);
```

**Desktop masking condition** · `crates/vault-app/src/listing.rs:217–221`

The desktop requires the canonical name on a card item.

```rust
pub fn is_card_number(item: &Item, field: &Field) -> bool {
    field.kind != FieldKind::Section
        && field.name.eq_ignore_ascii_case("number")
        && crate::templates::is_card(item)
}
```

**Text rendering** · `crates/vault-app/src/screens/main/detail.rs:1042–1044`

The ordinary text branch passes the entire value to the view.

```rust
FieldKind::Text | FieldKind::Email | FieldKind::Date | FieldKind::MonthYear => {
    div().truncate().child(value.to_string()).into_any_element()
}
```

**CLI masking condition** · `crates/vault-cli/src/main.rs:621–623`

The command recognizes only the exact field name and a case-insensitive, untrimmed current card tag.

```rust
if f.name.eq_ignore_ascii_case("number")
    && item.tags.iter().any(|t| t.eq_ignore_ascii_case("card"))
{
```

**Default CLI value** · `crates/vault-cli/src/main.rs:641–644`

A generic text field prints its sanitized value. Sanitization preserves digits.

```rust
match f.kind {
    _ if f.kind.is_sensitive() => "********".to_owned(),
    _ => shown(raw),
}
```

#### Additional excerpts from contributing reviews

**Stored type and name** · `crates/vault-core/src/import.rs:793–796`

The importer persists the assigned name and general text kind.

```rust
let kind = mask_secret(kind, name, value);
let name = names.claim(name);
let mut f = Field::new(name, kind, SecretString::new(value.to_owned()), now);
f.section = section.map(str::to_owned);
```

Source entry R07.3.

**Item category** · `crates/vault-core/src/import.rs:881–887`

The source category selects the template tag separately from each field type.

```rust
// 1Password category -> template tag (item kinds were removed on 2026-10-30).
let template = match src.category_uuid.as_str() {
    "003" => TAG_NOTE,
    "002" => TAG_CARD,
    "004" => TAG_IDENTITY,
    _ => TAG_LOGIN,
};
```

Source entry R07.3.

**Other locations cited by the checkpoint**

- `crates/vault-core/src/import.rs:861`
- `crates/vault-core/src/import.rs:794–795`
- `crates/vault-app/src/listing.rs:217–220`
- `crates/vault-core/src/import.rs:793–795`

<a id="finding-33"></a>

### Finding 33. The CLI prints full numbers for legacy cards without an explicit reveal

**Medium severity** · **High confidence** · Sensitive information displayed without concealment (CWE-200)  
Rule `sensitive-data-exposure` · Source entries R06.2, R07.1

The desktop recognizes cards from before the tag-based format and cards with whitespace around their tag. The CLI ignores both representations and prints a text-kind card number in full during an ordinary `get`. The number can remain in terminal scrollback or captured output.

**Root cause**

`get` runs each field through `display_value`. The command's card check recognizes a current tag only when its text matches `card` without surrounding spaces. A legacy `kind` stored in item extras and a whitespace-padded tag both fall through to ordinary text output.

**Assessment**

- Severity — An output recipient can see a full payment-card number on the affected record. The operator must first unlock the vault and request the item.
- Confidence — The legacy representation and whitespace normalization are explicit in the desktop implementation and its tests. The CLI uses a different condition and an unmasked fallback for text fields.

**Validation limits**

- No historical vault was opened at runtime. Third-party exposure requires a reader or recipient of the command output.

**Suggested fix**

Move the card-identity and number-field predicate into a shared core helper and apply it in the CLI and desktop before formatting a field.

**Regression tests from the checkpoint**

- Verify default CLI output conceals a synthetic number for a legacy card and a card with a whitespace-padded tag. Verify explicit reveal remains available.

#### Code evidence

**Item output** · `crates/vault-cli/src/main.rs:1124–1126`

The command passes its reveal flag through the renderer for every field.

```rust
for f in &item.fields {
    println!("{}", field_line(item, f, *reveal, *ids));
}
```

**CLI masking condition** · `crates/vault-cli/src/main.rs:621–623`

The command recognizes only the exact field name and a case-insensitive, untrimmed current card tag.

```rust
if f.name.eq_ignore_ascii_case("number")
    && item.tags.iter().any(|t| t.eq_ignore_ascii_case("card"))
{
```

**Default CLI value** · `crates/vault-cli/src/main.rs:641–644`

A generic text field prints its sanitized value. Sanitization preserves digits.

```rust
match f.kind {
    _ if f.kind.is_sensitive() => "********".to_owned(),
    _ => shown(raw),
}
```

**Desktop compatibility rule** · `crates/vault-app/src/templates.rs:154–162`

The desktop also recognizes pre-template card records carried in item extras.

```rust
pub fn is_card(item: &Item) -> bool {
    has_tag(&item.tags, Template::Card.tag()) || legacy_kind(item, Template::Card.tag())
}

/// Whether the item's extras hold the pre-template `kind` key with value `kind`.
fn legacy_kind(item: &Item, kind: &str) -> bool {
    item.extras.iter().any(|(k, v)| {
        k.as_text() == Some("kind") && v.as_text().is_some_and(|v| tag_matches(v, kind))
    })
```

**Tag normalization** · `crates/vault-app/src/templates.rs:129–133`

The desktop normalizes surrounding whitespace for tag comparisons.

```rust
/// The one rule for comparing tags: surrounding whitespace ignored, Unicode
/// case-insensitive. Used by `has_tag`, `tag_icon`, card masking and the editor's dedupe.
pub fn tag_matches(a: &str, b: &str) -> bool {
    a.trim().to_lowercase() == b.trim().to_lowercase()
}
```

#### Additional excerpts from contributing reviews

**Legacy card with no tags** · `crates/vault-core/tests/fixtures.rs:1688–1691`

The fixture reader confirms that the supported card marker survives decoding with an empty tag list.

```rust
let visa = by_title("Visa");
assert_eq!(visa.extras, vec![kind_extra("card")]);
assert!(visa.tags.is_empty());
assert_fields(
```

Source entry R07.1.

<a id="finding-34"></a>

### Finding 34. CSV migration can put a concealed credential in the item list

**Medium severity** · **High confidence** · Loss of field sensitivity during data transfer (CWE-212)  
Rule `sensitivity-loss-in-csv-migration` · Source entries R07.4

A password or other sensitive field named `username` can become visible in the desktop and CLI item lists after a vault-to-vault CSV migration. The disclosure persists in the imported vault after the CSV is deleted.

**Root cause**

The CSV exporter selects a non-section field by public column name before comparing field kinds. CSV import reconstructs a username as `Text` unless an OTP heuristic applies. The subsequent list views trust the reconstructed kind. The same name-based export also applies to the public URL and notes columns.

**Assessment**

- Severity — An ordinary list-output recipient can receive a full credential. The owner must migrate a record whose protected field bears a public column name.
- Confidence — The source regression asserts that a sensitive username is hidden before migration. The export, default import mapping and both list clients establish the change in behavior.

**Validation limits**

- This finding concerns later routine views. CSV export itself requires user action and intentionally creates a plaintext file. The importer separately masks recognized OTP content.

**Suggested fix**

Prevent public CSV columns from selecting sensitive source fields. Provide an explicit, loss-aware way to retain or omit fields that the interchange format cannot safely represent.

**Regression tests from the checkpoint**

- Round-trip a masked username through the default CSV workflow and verify that neither desktop nor CLI list output contains it.

#### Code evidence

**Name-based export** · `crates/vault-core/src/export.rs:24–30`

A protected field can win the public column by name.

```rust
fn value<'a>(item: &'a Item, name: &str, kind: FieldKind) -> &'a str {
    let mut fields = item.fields.iter().filter(|f| f.kind != FieldKind::Section);
    fields
        .clone()
        .find(|f| f.name.eq_ignore_ascii_case(name))
        .or_else(|| fields.find(|f| f.kind == kind))
        .map_or("", |f| f.value.expose_secret().as_str())
```

**Exported columns** · `crates/vault-core/src/export.rs:92–98`

Username, URL and notes use that selection.

```rust
let cells = [
    neutralise(item.title.as_str()),
    cell("username", FieldKind::Email),
    cell("password", FieldKind::Password),
    cell("url", FieldKind::Url),
    cell("notes", FieldKind::Notes),
    cell("totp", FieldKind::Totp),
```

**Imported column kinds** · `crates/vault-core/src/import.rs:535–543`

The CSV declares no original kind and username defaults to text.

```rust
let parts = [
    ("username", FieldKind::Text, resolve(&mapping.username, h)?),
    (
        "password",
        FieldKind::Password,
        resolve(&mapping.password, h)?,
    ),
    ("url", FieldKind::Url, resolve(&mapping.url, h)?),
    ("notes", FieldKind::Notes, resolve(&mapping.notes, h)?),
```

**Persisted field** · `crates/vault-core/src/import.rs:581–588`

The importer applies its OTP heuristic then persists the reconstructed kind and value.

```rust
if !value.is_empty() {
    let kind = mask_secret(*kind, name, value);
    budget.charge_field(name, value, None, item.fields.len())?;
    item.fields.push(Field::new(
        *name,
        kind,
        SecretString::new(value.to_owned()),
        now,
```

**Desktop subtitle** · `crates/vault-app/src/listing.rs:188–191`

An eligible username becomes visible directly in the item list.

```rust
pub fn subtitle(item: &Item) -> String {
    if let Some(f) = username_field(item) {
        return f.value.expose_secret().to_string();
    }
```

**CLI list column** · `crates/vault-cli/src/main.rs:473–477`

The CLI uses the reconstructed sensitivity to decide whether to return the username.

```rust
fn list_username(item: &Item) -> Option<String> {
    named_field(item, "username")
        .filter(|f| !f.kind.is_sensitive())
        .map(|f| sanitize_line(f.value.expose_secret()))
        .filter(|u| !u.is_empty())
```

**Original concealment control** · `crates/vault-app/src/listing.rs:227–233`

Before migration this check keeps a sensitive username out of the list.

```rust
pub fn username_field(item: &Item) -> Option<&Field> {
    item.fields
        .iter()
        // A section heading named "Username" is a heading, not the username.
        .find(|f| f.kind != FieldKind::Section && f.name.eq_ignore_ascii_case("username"))
        .filter(|f| !f.kind.is_sensitive())
        .or_else(|| item.fields.iter().find(|f| f.kind == FieldKind::Email))
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/listing.rs:188–190`

<a id="finding-35"></a>

### Finding 35. A CLI edit can save an environment-supplied password as visible text

**Medium severity** · **High confidence** · Unsafe field type during credential creation (CWE-522)  
Rule `unmasked-secret-field-creation` · Source entries R07.5

When the target field is absent, `--set-env` saves the supplied credential as `Text`. This also happens when the same edit explicitly adds a password field of that name. The new password field remains empty while the separately created text field contains the secret.

**Root cause**

The CLI places environment-backed values into the same assignment list as ordinary text. The edit engine handles all assignments before adding typed fields. A new named assignment creates text even if a same-name password field is declared in that edit.

**Assessment**

- Severity — A recipient of ordinary item output can receive a reusable credential. The owner must use a named target that does not already exist. Existing password fields keep their type.
- Confidence — Verified edit-plan construction, name resolution, ordering of assignments before typed additions, and default CLI and desktop display.

**Validation limits**

- CLI help describes `--set-env` as behaving like `--set` and documents implicit text creation. It also recommends environment input for secrets. Existing typed field updates preserve their kind and vault-at-rest encryption still applies.

**Suggested fix**

Resolve environment-backed assignments against explicitly typed additions and existing fields before writing. Reject an untyped new secret target or require an explicit field kind.

**Regression tests from the checkpoint**

- Check that one edit declaring a password field and supplying its value from the environment creates exactly one masked field.
- Check that an absent named target cannot silently save an environment-supplied credential as visible text.

#### Code evidence

**Environment and typed addition** · `crates/vault-cli/src/main.rs:1177–1185`

The environment value goes into ordinary assignments, while the declared kind goes into a separate list.

```rust
for s in &a.set_envs {
    let (key, var) = s
        .split_once('=')
        .context("--set-env expects <field>=<ENVVAR>")?;
    plan.sets
        .push((edit::parse_field_ref(key)?, env_secret(var)?));
}
for s in &a.adds {
    plan.adds.push(edit::parse_add(s)?);
```

**Missing named target** · `crates/vault-cli/src/edit.rs:191–197`

The assignment immediately creates a text field for a missing name.

```rust
FieldRef::Name(name) => {
    if name_matches(item, name).next().is_some() {
        v.set_field_named(item_id, name, value, now)?;
    } else {
        let f = Field::new(name.clone(), FieldKind::Text, value, now);
        v.update(item_id, now, |it| it.fields.push(f))?;
    }
```

**Subsequent typed addition** · `crates/vault-cli/src/edit.rs:226–230`

The explicit field is appended separately after the secret was written.

```rust
for a in &plan.adds {
    let value = a.value.clone();
    it.fields
        .push(Field::new(a.name.clone(), a.kind, value, now));
}
```

**CLI text fallback** · `crates/vault-cli/src/main.rs:641–644`

Ordinary get output includes the value of the newly created text field.

```rust
match f.kind {
    _ if f.kind.is_sensitive() => "********".to_owned(),
    _ => shown(raw),
}
```

**Desktop text rendering** · `crates/vault-app/src/screens/main/detail.rs:1042–1044`

The stored type also makes the value visible in the desktop item view.

```rust
FieldKind::Text | FieldKind::Email | FieldKind::Date | FieldKind::MonthYear => {
    div().truncate().child(value.to_string()).into_any_element()
}
```

**Other locations cited by the checkpoint**

- `crates/vault-cli/src/edit.rs:226–229`

<a id="finding-36"></a>

### Finding 36. A sync-folder rescan can stall the desktop before any conflict is processed

**Medium severity** · **High confidence** · Unbounded synchronous filesystem work (CWE-407)  
Rule `unbounded-foreground-directory-scan` · Source entries R07.6

Starting or rescanning the file watcher enumerates the entire package and its parent on the caller's thread. A large shared folder can delay the desktop even when none of its entries is a vault conflict. Resuming a full candidate page walks both directories again.

**Root cause**

The queue retains a bounded set of candidates, but building that set visits all entries. A continuation compares each candidate against its saved path key on another fresh traversal. The desktop performs this work synchronously before taking its bounded processing batch.

**Assessment**

- Severity — A writer to a watched sync folder can cause a foreground stall on one user's machine without a vault password. The number of entries and storage latency determine the duration.
- Confidence — Verified that startup requests the first scan, that poll invokes later scans before enforcing its candidate limit, and that page continuation retains a path key without retaining directory iteration progress.

**Validation limits**

- Requires a startup or rescan of the affected folder. The queue and number of processed candidates per poll are bounded. Timing was not measured.

**Suggested fix**

Move directory enumeration off the UI thread, retain iteration progress between slices and bound each slice by examined entries or elapsed time.

**Regression tests from the checkpoint**

- Verify that a rescan of a directory containing unrelated files yields after a bounded number of examined entries.
- Verify that later pages advance through the directory without restarting enumeration.

#### Code evidence

**Initial watcher scan** · `crates/vault-sync/src/watch.rs:185–186`

Starting the watcher requests and runs its first page.

```rust
watcher.queue.request_scan();
watcher.scan_if_due();
```

**Complete directory enumeration** · `crates/vault-sync/src/watch.rs:205–220`

The match filter executes inside an unbounded iteration over both directories.

```rust
fn scan_candidates(dir: &Path, package: &Path, package_name: &str, offer: &mut dyn FnMut(PathBuf)) {
    let mut send_matching = |d: &Path, matches: &dyn Fn(&str) -> bool| {
        let Ok(entries) = fs::read_dir(d) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            if let Some(name) = name.to_str()
                && matches(name)
            {
                offer(d.join(name));
            }
        }
    };
    send_matching(dir, &|n| classify(n, package_name).is_some());
    send_matching(package, &|n| classify_inner(n).is_some());
```

**Bounded result set** · `crates/vault-sync/src/watch.rs:312–321`

The page discards extra matches after visiting them, limiting memory while leaving enumeration work unbounded.

```rust
visit(&mut |path| {
    let key = package::path_key(&path);
    if after.as_ref().is_some_and(|a| key <= *a) || self.pending.contains_key(&key) {
        return;
    }
    page.insert(key, path);
    if page.len() > room {
        page.pop_last();
        capped = true;
    }
```

**Processing budget** · `crates/vault-sync/src/synced/reconcile.rs:137–140`

The candidate budget applies only after the scan returns.

```rust
watcher.scan_if_due();
let batch: Vec<PathBuf> = std::iter::from_fn(|| watcher.queue.pop())
    .take(CANDIDATES_PER_POLL)
    .collect();
```

**Desktop sync tick** · `crates/vault-app/src/state/sync.rs:551`

The desktop calls the polling operation directly.

```rust
let drained = self.vault.as_mut().map_or(0, SyncedVault::poll);
```

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/watch.rs:312–324`

<a id="finding-38"></a>

### Finding 38. A save can read an oversized sync file into memory during its final identity check

**Medium severity** · **High confidence** · Uncontrolled memory allocation (CWE-789)  
Rule `unbounded-file-comparison` · Source entries R08.1

The normal primary read enforces a 64 MiB limit. A later identity check on a changed filesystem entry can allocate and read the primary’s full reported size, stalling or terminating a local vault process during save.

**Root cause**

Reconciliation retains a placeholder digest for an oversized file. The next matching stat promotes it to a content identity. During publication, the comparison fallback trusts the cached length when it allocates a buffer.

**Assessment**

- Severity — A sync-folder writer can affect the availability of one client beyond the shared file itself. The path requires a cached oversized observation and a provider-side identity change during the save.
- Confidence — Source establishes both the normal read cap and an allocation based solely on metadata on the fallback path. Actual memory pressure and timing depend on the filesystem and host.

**Validation limits**

- Unchanged identity returns immediately. Different size or mtime fails the comparison without allocating. The review did not execute the application or measure memory pressure.

**Suggested fix**

Represent an oversized observation without a digest. Refuse content-equivalence checks above the vault cap, and hash bounded files incrementally.

**Regression tests from the checkpoint**

- Check that comparing a previously rejected file with a changed identity returns without reading its contents.

#### Code evidence

**Rejected file observation** · `crates/vault-sync/src/synced/reconcile.rs:309–312`

The rejected entry retains its observed size and a placeholder hash.

```rust
let mut seen = fingerprint(Some(&meta), &[]);
seen.size = meta.len();
seen.hash = [0; 32];
self.last_written = Some(seen);
```

**Cached observation reused as a content identity** · `crates/vault-sync/src/synced/reconcile.rs:297–300`

The stat shortcut cannot distinguish a real digest from the placeholder.

```rust
if let Some(lw) = self.last_written.filter(|lw| lw.stat_matches(&meta)) {
    // Unchanged since we last wrote or read it: those bytes' hash identifies it.
    self.primary_seen = Some(FileId::of(&meta).with_hash(lw.hash));
    return Ok(None);
```

**Guarded publication** · `crates/vault-sync/src/synced.rs:855–862`

A dirty save uses the observed identity to select guarded replacement.

```rust
    // Always set by the pre-write read when the primary exists; fail closed if not.
    Mode::ReplaceIf(
        self.primary_seen
            .ok_or_else(|| SyncError::PrimaryChangedDuringSave(self.file.clone()))?,
    )
};
run_before_primary_write();
let durable = self.write(&bytes, mode)?;
```

**Identity fallback accepts matching size and time** · `crates/vault-sync/src/atomic.rs:88–96`

A file whose identity changed but whose size and mtime match can enter the content-comparison branch.

```rust
let (Some(hash), true) = (
    self.hash,
    (current.size, current.mtime) == (self.size, self.mtime),
) else {
    return false;
};
let Ok(file) = crate::package::open_regular(path) else {
    return false;
};
```

**Comparison allocates from the stored size** · `crates/vault-sync/src/atomic.rs:97–101`

This allocation and the subsequent read use file size without the primary read limit.

```rust
let mut bytes = Vec::with_capacity(usize::try_from(self.size).unwrap_or(0));
if file
    .take(self.size.saturating_add(1))
    .read_to_end(&mut bytes)
    .is_err()
```

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/atomic.rs:97–100`
- `crates/vault-sync/src/synced/reconcile.rs:297–313`
- `crates/vault-sync/src/synced.rs:856–862`

<a id="finding-39"></a>

### Finding 39. Items with many imported fields can repeatedly stall desktop sync

**Medium severity** · **High confidence** · Inefficient algorithmic complexity (CWE-407)  
Rule `quadratic-field-reconciliation` · Source entries R08.3

A 1PUX import can add a valid item whose fields take quadratic work to reconcile. Later changes on another device can repeat this work on the desktop UI thread, even when the imported item itself has not changed.

**Root cause**

Import builds live items from permitted section fields. On reconciliation, a shared live item enters field merging before the unchanged-record check. Each field searches the opposite vector for its ID. Primary reconciliation performs the merge in both directions within a desktop poll.

**Assessment**

- Severity — An import supplier can create persistent processing overhead on a syncing client within the permitted input size. The user must accept the import and use peer synchronization.
- Confidence — The per-field lookup is a linear search, the surrounding loops search in both directions, and desktop polling calls reconciliation synchronously. A runtime duration was not measured.

**Validation limits**

- Unchanged primary fingerprints skip merging. The actual pause depends on hardware and data. The review did not benchmark the application.

**Suggested fix**

Index each side’s fields by ID once per merge while preserving output order. Skip field merging when the item and its record extras are equal.

**Regression tests from the checkpoint**

- Check that reconciliation work grows approximately linearly with the number of matching fields while preserving existing merge behavior.

#### Code evidence

**Per-item input limit** · `crates/vault-core/src/import.rs:103–105`

A permitted import can have many fields without exceeding an input limit.

```rust
/// Most fields one imported item may hold. A real item has a dozen; the reviewer's hostile
/// shapes held hundreds of thousands. Second line behind the byte budget (M-07).
pub(crate) const MAX_FIELDS_PER_ITEM: usize = 10_000;
```

**Accepted records enter vault state** · `crates/vault-app/src/state/transfer.rs:412–416`

Imported records become persisted items shared with other devices.

```rust
let result = vault.edit(|v| {
    for item in items {
        v.insert(item, now);
    }
    Ok(())
```

**Merge starts before unchanged-record detection** · `crates/vault-core/src/vault/merge.rs:391`

A record present on both sides enters this merge before the equality decision at line 403.

```rust
let mut merged = merge_items(ours, theirs);
```

**Lookup for each winner field** · `crates/vault-core/src/vault/merge.rs:588–590`

The loop looks up each field in the opposing vector.

```rust
for w in &winner.fields {
    match loser.field_by_id(w.id) {
        None => fields.push(w.clone()),
```

**Lookup for each loser field** · `crates/vault-core/src/vault/merge.rs:603–605`

The reverse pass repeats the same lookup pattern.

```rust
for l in &loser.fields {
    if winner.field_by_id(l.id).is_none() {
        fields.push(l.clone());
```

**Field lookup scans a vector** · `crates/vault-core/src/item.rs:561–563`

This search makes the surrounding per-field work quadratic.

```rust
pub fn field_by_id(&self, id: Uuid) -> Option<&Field> {
    self.fields.iter().find(|f| f.id == id)
}
```

**Desktop runs the poll synchronously** · `crates/vault-app/src/state/sync.rs:551`

The UI thread waits for authenticated reconciliation, whose two merge calls are in synced/reconcile.rs at lines 398 and 407.

```rust
let drained = self.vault.as_mut().map_or(0, SyncedVault::poll);
```

**Other locations cited by the checkpoint**

- `crates/vault-core/src/vault/merge.rs:588–589`
- `crates/vault-app/src/state/sync.rs:551`

<a id="finding-42"></a>

### Finding 42. Library recovery can overwrite a newly arrived primary without saving a pre-restore copy

**Medium severity** · **High confidence** · Time-of-check time-of-use race during recovery (CWE-367)  
Rule `unconditional-restore-replacement` · Source entries R08.6

During a verbatim recovery through the sync library, observing an oversized primary disables the identity guard for the later replacement. If the provider delivers a valid vault before publication, recovery can overwrite that newer file without preserving it locally.

**Root cause**

Verbatim recovery normally guards the primary by the identity observed when deciding which bytes to preserve. An oversized file is reduced to an absent value plus an oversized flag, losing that identity. The flag selects unconditional replacement, which never checks whether the primary changed during staging.

**Assessment**

- Severity — The loss concerns a single primary and its local recovery point. It requires a library caller on the verbatim path, an authenticated backup, an oversized observation and a concurrent provider update. The shipping desktop Settings flow uses a different path.
- Confidence — The public restore API, oversized branch, write mode and unconditional rename are explicit in source. Existing test source covers valid files arriving before the locked read. Actual provider timing and the presence of copies elsewhere were not measured.

**Validation limits**

- The affected consumer is the public sync recovery API. The review did not establish this verbatim branch in the shipping desktop Settings action. Other devices or provider history may retain the overwritten file.

**Suggested fix**

Keep a metadata-only identity for an oversized primary. Replace it only if the identity still matches; otherwise restart recovery from the current file before deciding which bytes to preserve.

**Regression tests from the checkpoint**

- During verbatim recovery, substitute a new valid primary after an oversized observation and verify it is re-evaluated or left intact.

#### Code evidence

**Oversized primary loses identity** · `crates/vault-sync/src/synced/restore.rs:131–139`

The read result retains only a boolean flag for the oversized file.

```rust
let mut oversized = false;
let current = match self.read_parsed(&self.file) {
    // Not a vault this app wrote; too large to keep a copy of.
    Err(SyncError::PrimaryTooLarge(p)) => {
        tracing::warn!(path = %p.display(), "primary is oversized; restoring without a pre-restore copy");
        oversized = true;
        None
    }
    r => r?,
```

**Pre-restore copy is skipped** · `crates/vault-sync/src/synced/restore.rs:200–203`

The recovery decision has no captured bytes for that observation.

```rust
None => {
    tracing::warn!(path = %self.path.display(), "primary is missing or oversized; restoring without a pre-restore copy");
    None
}
```

**Verbatim recovery selects unconditional replacement** · `crates/vault-sync/src/synced/restore.rs:206–212`

The oversized branch does not bind publication to the observed file.

```rust
if path == RestorePath::Verbatim {
    let mode = match &current {
        Some(read) => Mode::ReplaceIf(read.id),
        None if oversized => Mode::Replace,
        None => Mode::NoReplace,
    };
    return self.restore_verbatim(backup, mode, write_lock);
```

**Verbatim writer forwards the selected mode** · `crates/vault-sync/src/synced/restore.rs:383–385`

The write receives the backup bytes and the unguarded mode.

```rust
run_before_primary_write();
let durable = self.write(&backup.bytes, mode)?;
drop(write_lock);
```

**Only conditional replacement checks the target** · `crates/vault-sync/src/atomic.rs:292–301`

An independently arriving valid file is not checked before the unconditional rename.

```rust
if let Mode::ReplaceIf(expected) = mode
    && !expected.still_at(path)
{
    tracing::warn!(path = %path.display(), "target changed since it was read; not replacing it");
    return Err(SyncError::PrimaryChangedDuringSave(path.to_owned()));
}

match mode {
    Mode::Replace | Mode::ReplaceIf(_) => {
        fs::rename(&tmp, path).map_err(|e| SyncError::io(path, e))?;
```

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/synced.rs:1382–1387`

<a id="finding-43"></a>

### Finding 43. A sync update can reveal or copy a different password-history entry

**Medium severity** · **High confidence** · information_disclosure (CWE-200)  
Rule `insufficient-identity-binding` · Source entries R09.1

While a password-history entry is visible, a sync merge can assign its reveal state to another, still-masked entry. A copy action issued against the older view can likewise place the other password on the clipboard.

**Root cause**

A history key names a row by timestamp, field identifier, ordinal and password length. Merging can reorder the history while keeping the item selected. Both the shared renderer and copy lookup accept an equal-length replacement at the old ordinal.

**Assessment**

- Severity — The exposure is limited to history for the same unlocked item. It requires a colliding update and an active disclosure or pending copy. A person viewing the window or receiving the pasted value can learn a credential the owner did not select.
- Confidence — The key construction, merge ordering, redraw and clipboard lookup all use the same fields. The existing regression test exercises a length mismatch, leaving equal-length replacements unprotected.

**Validation limits**

- An authenticated history change is required. The review did not observe a live disclosure or establish that a previous password still authenticates.

**Suggested fix**

Bind reveal and copy actions to an immutable history entry or to the history revision. Clear reveals and reject stale copy actions when the history changes. Apply the same rule to the detached window.

**Regression tests from the checkpoint**

- Keep one row revealed during an equal-length, same-timestamp reorder and verify the replacement remains masked in both windows.
- Deliver an old copy action after that refresh and verify the clipboard is unchanged.

#### Code evidence

**History row identity** · `crates/vault-app/src/state/session.rs:79–84`

The key includes a position within the timestamp and field group and the password byte length. Different values can have the same key across revisions.

```rust
Some(Self {
    replaced_at: h.replaced_at,
    field_id: h.field_id,
    nth: entries[..i].iter().filter(same).count(),
    len: h.value.expose_secret().len(),
})
```

**History ordering after a merge** · `crates/vault-core/src/vault/merge.rs:888–895`

After combining the two histories, core sorts values with the same timestamp by password text. That ordering can change an existing row’s position.

```rust
pub(crate) fn normalize_history(history: &mut Vec<HistoryEntry>) {
    history.sort_by(|a, b| {
        b.replaced_at
            .cmp(&a.replaced_at)
            .then_with(|| a.value.expose_secret().cmp(b.value.expose_secret()))
            .then_with(|| b.field_id.is_some().cmp(&a.field_id.is_some()))
            .then_with(|| a.field_id.cmp(&b.field_id))
    });
```

**Selection retained on refresh** · `crates/vault-app/src/state/session.rs:203–209`

A still-visible selected item keeps its existing reveal state when a merge refreshes the listing.

```rust
self.listing_version = self.listing_version.wrapping_add(1);
let keep = self
    .selection
    .is_some_and(|id| self.listing.items.contains(&id) || self.is_editing());
if !keep {
    self.set_selection(self.listing.items.first().copied());
}
```

**Reveal state lookup** · `crates/vault-app/src/screens/main/detail.rs:1325–1333`

The renderer derives a key from the updated history and applies any reveal previously associated with that key.

```rust
let entries = history
    .iter()
    .take(HISTORY_SHOWN)
    .enumerate()
    .filter_map(|(j, h)| Some((j, h, HistoryKey::of(history, j)?)))
    .map(|(j, h, key)| {
        let stamp = h.replaced_at;
        let shown_plain = peek || revealed.contains(&key);
        // Version 2 entries know their field: say which one (its name now, or that it
```

**Revealed history value** · `crates/vault-app/src/screens/main/detail.rs:1380–1385`

The new row’s password is drawn in clear text when a previous row’s reveal matches.

```rust
let sfx = sfx.clone();
let el = if shown_plain {
    mono(h.value.expose_secret().to_string(), cx)
        .debug_selector(move || format!("history-plain {j}{sfx}"))
} else {
    mono(text::DOTS, cx).debug_selector(move || format!("history-masked {j}{sfx}"))
```

**Lookup for a previously rendered copy action** · `crates/vault-app/src/state/session.rs:88–94`

A pending copy action also accepts a replacement of the same byte length at that position.

```rust
pub fn find(self, history: &[HistoryEntry]) -> Option<&HistoryEntry> {
    history
        .iter()
        .filter(|h| h.replaced_at == self.replaced_at && h.field_id == self.field_id)
        .nth(self.nth)
        .filter(|h| h.value.expose_secret().len() == self.len)
}
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/session.rs:76–94`
- `crates/vault-app/src/screens/item_window.rs:270–274`

<a id="finding-45"></a>

### Finding 45. A tag-heavy 1Password import can repeatedly stall the desktop vault

**Medium severity** · **High confidence** · Algorithmic complexity (CWE-407)  
Rule `quadratic-tag-counting` · Source entries R10.1

The sidebar counts tags by searching a growing list for each tag. An accepted import containing many distinct tags across items can stall the foreground thread during import and again on later vault changes. The app handles lock notifications on that same thread.

**Root cause**

Import limits apply to input bytes and tags per item. The global tag counter uses a vector, repeatedly scanning entries collected from previous items before inserting each distinct tag.

**Assessment**

- Severity — An input supplier can cause repeatable disruption of one desktop vault after an authorized import. The actual delay depends on the number of distinct tags and the machine.
- Confidence — The importer, foreground callback and repeated global searches were verified in source. The delay depends on the data and machine.

**Validation limits**

- No runtime timings were collected. The availability impact is confined to the affected desktop process.

**Suggested fix**

Use a per-item set for normalized tags and a vault-wide map for counts. Keep the first display spelling and sort the finished output once.

**Regression tests from the checkpoint**

- Check deduplication by case and the growth of counting work as the number of unique tags increases across many items.

#### Code evidence

**Global tag lookup** · `crates/vault-app/src/listing.rs:72–75`

With distinct keys the lookup scans all previous tag entries on each insertion.

```rust
match tags.iter_mut().find(|t| t.0 == key) {
    Some(t) => t.2 += 1,
    None => tags.push((key.clone(), tag.clone(), 1)),
}
```

**Foreground import callback** · `crates/vault-app/src/state/transfer.rs:422–423`

The desktop recounts tags synchronously before scheduling the save. Content changes and backup opening also invoke the counter.

```rust
self.vault_changed();
self.schedule_autosave(cx);
```

**Accepted tags reach item metadata** · `crates/vault-core/src/import.rs:900–903`

Accepted tags keep their source values across many items.

```rust
for tag in overview.tags.0.iter().map(String::as_str) {
    budget.charge_tag(tag, item.tags.len())?;
    item.tags.push(tag.to_owned());
}
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/listing.rs:66–76`
- `crates/vault-core/src/import.rs:900–905`
- `crates/vault-app/src/state/transfer.rs:422`
- `crates/vault-app/src/state/session.rs:171–174`
- `crates/vault-app/src/screens/backup.rs:404–409`

<a id="finding-46"></a>

### Finding 46. Sync can restore a password or PIN that was deleted from item history

**Medium severity** · **High confidence** · Incomplete deletion of sensitive history (CWE-459)  
Rule `history-deletion-version-mismatch` · Source entries R10.2

An authentic older copy can cause sync to save a previously deleted password or PIN back into the current item’s history. The user’s deletion marker can still be present. The active credential stays current, and subsequent vault copies can retain the historical value again.

**Root cause**

Local edits identify a historical value by when it was replaced. Merging the older field identifies that value by when it was written. Removing history retains only the former identifier, so the merge creates an entry that the removal filter does not recognize.

**Assessment**

- Severity — A sync-folder writer with an older authentic copy can undo a specific deletion in the current encrypted vault. The writer does not gain access to plaintext.
- Confidence — Source inspection verified the two timestamp assignments, removal filter, same-key conflict merge and save. An existing merge test covers matching timestamps only.

**Validation limits**

- Requires an intact older same-key copy where the same live field still holds that value. Existing backups may separately retain the value. No runtime test was run.

**Suggested fix**

Use a stable identity for a historical field version in both edit and merge paths. Persist a removal marker for that identity and apply it before deriving a history entry from the older field.

**Regression tests from the checkpoint**

- Remove a previous password or PIN, merge an authentic copy from before the change, and verify in both merge directions that the old value stays absent while the active value remains current.

#### Code evidence

**Edit records when a value was replaced** · `crates/vault-core/src/vault.rs:1034–1041`

A change records the old password or PIN under the replacement timestamp.

```rust
let previous = std::mem::replace(&mut field.value, value);
field.modified_at = at;
if merge::keeps_history(field.kind) {
    item.history.push(HistoryEntry {
        value: previous,
        replaced_at: at,
        field_id: Some(field_id),
    });
```

**Removal retains the timestamp** · `crates/vault-core/src/vault.rs:1146–1149`

Removal keeps a history stamp that peers must honor.

```rust
item.history.retain(|h| h.replaced_at != replaced_at);
item.removed_history.push(replaced_at);
merge::normalize_removed_history(&mut item.removed_history);
restamp(item, stamp(now, item.modified_at), device_id);
```

**Reconciliation assigns a different stamp** · `crates/vault-core/src/vault/merge.rs:644–650`

The backfilled entry represents the same old value but carries its earlier modification time.

```rust
if !present {
    history.push(HistoryEntry {
        value: lost.value.clone(),
        replaced_at: lost.modified_at,
        field_id: Some(lost.id),
    });
}
```

**Deletion filter compares timestamps** · `crates/vault-core/src/vault/merge.rs:652–656`

The earlier timestamp survives a filter containing the later identifier.

```rust
let mut removed_history = ours.removed_history.clone();
removed_history.extend_from_slice(&theirs.removed_history);
normalize_removed_history(&mut removed_history);
history.retain(|h| !removed_history.contains(&h.replaced_at));
normalize_history(&mut history);
```

**Other locations cited by the checkpoint**

- `crates/vault-core/src/vault/merge.rs:645–649`

<a id="finding-47"></a>

### Finding 47. Key rotation can remove recoverable attachments before the new vault is durable

**Medium severity** · **High confidence** · Recovery integrity (CWE-754)  
Rule `rotation-directory-sync-durability` · Source entries R11.1

On a volume that cannot confirm a directory sync, key rotation reports success and deletes the old attachment files. A subsequent storage interruption can leave the old vault pointing to files that have already been removed. If the password was changed as part of rotation, the recovered primary can also require the previous password.

**Root cause**

The rotation writes new attachment references, then relies on the shared writer's directory-sync result before deleting old files. Unsupported directory sync is converted to success, selecting the destructive cleanup branch.

**Assessment**

- Severity — The impact is bounded to the rotated vault and requires specific storage behavior and a subsequent interruption. The application deletes recovery material within that interval.
- Confidence — The success conversion, deletion and desktop status follow directly from the code. Persistence after power loss depends on the volume.

**Validation limits**

- The rollback and missing-attachment outcome requires a volume with no equivalent independent durability guarantee and an interruption before metadata is persistent.
- The code paths were inspected statically. No filesystem crash or actual loss was observed.

**Suggested fix**

Represent an unsupported directory sync as unconfirmed durability. Keep both sets of attachment files and the retry state until the new primary and its attachment directory are confirmed durable. Show the existing unconfirmed-save warning in the interim.

**Regression tests from the checkpoint**

- Simulate an unsupported directory barrier during rotation and assert that both attachment generations remain and the UI presents the unconfirmed-save warning.

#### Code evidence

**Rotation commits the updated references** · `crates/vault-sync/src/synced/rotate.rs:286–291`

Key rotation uses the shared save path to publish the references that correspond to the newly sealed attachments.

```rust
// The save's orphan pass waits until the old blobs are gone (phase 4): it would only
// move them into quarantine first.
self.orphan_pass = Some((wanted, SystemTime::now(), self.prune_clock_offset));
if let Err(e) = self.save_locked(None) {
    if self.rotated_file_on_disk() {
        // Renamed into place but not confirmed durable: the rotation stands (the
```

**Unsupported directory sync maps to success** · `crates/vault-sync/src/atomic.rs:338–343`

The atomic writer treats an unsupported directory barrier as a successful durability result.

```rust
let dir_sync = match synced {
    Ok(()) => Ok(()),
    Err(e) if dir_sync_ignorable(&e) => {
        tracing::debug!(dir = %dir.display(), error = %e, "directory fsync unsupported; skipped");
        Ok(())
    }
```

**The session accepts the result** · `crates/vault-sync/src/synced.rs:866–872`

The session clears its pending save when the directory result is successful.

```rust
// The rename happened but the directory fsync failed (03 §2 step 5): not known
// durable, so stay dirty and let the next save write (and fsync) again.
durable?;
self.dirty = false;
self.dirty_from_corrupt = false;
self.maybe_backup(&bytes);
self.orphan_cleanup(false);
```

**Old attachment copies are removed** · `crates/vault-sync/src/synced/rotate.rs:327–337`

The successful save branch starts destructive cleanup and reports the rotation as durable.

```rust
} else {
    gone.iter()
        .filter(|id| attachments::remove_blob_copies(&dir, **id))
        .count()
};
self.orphan_cleanup(true);
tracing::info!(resealed = total, old_blobs_left, "rotated the vault key");
Ok(RotateOutcome::Rotated {
    resealed: total,
    old_blobs_left,
    durable: true,
```

**The desktop displays success** · `crates/vault-app/src/state/rotation.rs:185–190`

Only an unconfirmed outcome selects the warning about keeping the prior password.

```rust
fn outcome_toast(old_blobs_left: usize, durable: bool) -> Toast {
    if durable {
        Toast::window(replaced_message(old_blobs_left))
    } else {
        Toast::danger(NOT_DURABLE)
    }
```

<a id="finding-50"></a>

### Finding 50. Release builds pass the fallback Apple notarization password to build-time dependencies

**Medium severity** · **High confidence** · Release credential exposure (CWE-526)  
Rule `notary-credential-in-build-environment` · Source entries R11.4

When a maintainer supplies the Apple app-specific password through the documented fallback, Cargo and build-time dependency code inherit it during compilation. A dependency can receive a reusable notarization credential even though its role requires only build access. The compilation also runs in dry-run mode.

**Root cause**

The fallback credential enters the top-level packaging process before it executes Cargo. The build runs with the inherited environment. Credential use for its intended purpose occurs only later in the notarization function.

**Assessment**

- Severity — This exposes a reusable release secret, with a restricted entry path that requires both the fallback configuration and a build component with execution access.
- Confidence — The release script reads the fallback from its inherited environment and starts Cargo without removing it. Credential use by any particular child was not observed.

**Validation limits**

- Requires the environment-variable fallback and a build-time component that reads or records its environment. A profile-only invocation with no exported password avoids this route.
- The scan established no actual disclosure, signing-key access or Apple account privileges beyond intended notarization.

**Suggested fix**

Build and inspect artifacts in an environment that has no notarization credentials. Make a protected Keychain profile available only to the separate notarization step.

**Regression tests from the checkpoint**

- Use a synthetic sentinel to verify that build and dry-run subprocesses receive no notarization password.

#### Code evidence

**The release script requires the fallback in its environment** · `scripts/package.sh:36–42`

When a profile is unavailable, the script requires the exported Apple identity, team ID and password.

```bash
if [[ $SKIP_NOTARIZE -eq 0 ]]; then
  if [[ -z "${VAULT_NOTARY_KEYCHAIN_PROFILE:-}" ]]; then
    for var in VAULT_NOTARY_APPLE_ID VAULT_NOTARY_TEAM_ID VAULT_NOTARY_PASSWORD; do
      if [[ -z "${!var:-}" ]]; then
        missing+=("$var")
      fi
    done
```

**Cargo inherits that environment for release compilation** · `scripts/package.sh:241–244` · selected lines

The build executes before notarization and receives the fallback without a scoped environment. Build scripts and procedural macros inherit the build environment.

```bash
echo "+ cargo build --locked --profile dist -p vault-app --target-dir $BUILD_DIR"
cargo build --locked --profile dist -p vault-app --target-dir "$BUILD_DIR"
if [[ ! -f "$DIST_BIN" ]]; then
```

**The same secret grants access to the notarization service** · `scripts/package.sh:174–177`

The later notary operation uses the inherited value as a reusable credential.

```bash
xcrun notarytool store-credentials "$name" \
  --apple-id "$VAULT_NOTARY_APPLE_ID" \
  --team-id "$VAULT_NOTARY_TEAM_ID" \
  --password "$VAULT_NOTARY_PASSWORD" --no-validate >/dev/null
```

**Other locations cited by the checkpoint**

- `scripts/package.sh:242–243`

<a id="finding-55"></a>

### Finding 55. A copied password can remain on the clipboard after Vault crashes

**Medium severity** · **High confidence** · Incomplete cleanup of sensitive clipboard data (CWE-459)  
Rule `insufficient-expiration-of-sensitive-data` · Source entries R13.2

If Vault exits abnormally before its clipboard timer fires, the macOS pasteboard can keep the copied value past the displayed expiry. On relaunch, Vault has lost the ownership token it would need to clear that entry. A later paste can disclose that one value to an unintended recipient.

**Root cause**

The pasteboard server owns the text, while the publishing process alone owns the expiry timer, deadline and change count.

**Assessment**

- Severity — One current clipboard entry, potentially a reusable credential, can reach a later paste recipient. This requires an abnormal exit on the same Mac, followed by use or reading of the unchanged pasteboard.
- Confidence — The source explicitly identifies a pasteboard-server copy, an in-process timer and an empty ownership token on startup. Specific macOS versions and termination modes were not tested.

**Validation limits**

- The pasteboard must remain unchanged in the same login session. Runtime clipboard persistence was not measured.

**Suggested fix**

Enforce expiry independently of the Vault process, for example by serving the pasteboard value on demand only while Vault and the deadline are valid. Preserve the change-count check so cleanup respects subsequent copies.

**Regression tests from the checkpoint**

- Verify the old value becomes unavailable after publisher termination and that a newer copy from another app survives cleanup.

#### Code evidence

**Native pasteboard text** · `crates/vault-macos/src/pasteboard.rs:108–120`

The host-only, concealed entry still contains a normal text representation held by the pasteboard server.

```rust
pb.prepareForNewContentsWithOptions(NSPasteboardContentsOptions::CurrentHostOnly);
// Marker first: a clipboard manager polling `changeCount` between the
// two calls must never see the text without the concealed type. Stop
// at the first failure and clear, so nothing half-written stays.
for (t, v) in [(CONCEALED_TYPE, ""), (PLAIN_TEXT_TYPE, text)] {
    // The NSString copy of the secret is not zeroized; AppKit owns it
    // from here and the pasteboard server holds its own copy anyway.
    if !pb.setString_forType(&NSString::from_str(v), &pb_type(t)) {
        pb.clearContents();
        return None;
    }
}
Some(pb.changeCount() as i64)
```

**Expiry timer** · `crates/vault-app/src/state/session.rs:395–403`

Both the deadline and the scheduled task belong to AppState.

```rust
let secs = self.settings.clipboard_clear_secs;
let ttl = Duration::from_secs(u64::from(secs));
// The timer clears on time while awake; the deadline catches a sleep (L-13).
self.set_clipboard_deadline(generation, ttl);
self.clipboard_clear = Some(cx.spawn(async move |this, cx| {
    cx.background_executor().timer(ttl).await;
    this.update(cx, |this, _| this.clipboard_timer_fired(generation))
        .ok();
}));
```

**New instance ownership** · `crates/vault-app/src/clipboard.rs:52–57`

A new instance starts without the change count for the previous publication.

```rust
impl Clipboard {
    pub fn new(board: Box<dyn Pasteboard>) -> Self {
        Self {
            board,
            ours: None,
            generation: 0,
```

**Ownership-aware removal** · `crates/vault-app/src/clipboard.rs:76–80`

Cleanup needs the previous write's change count. It skips an entry whose ownership is unknown.

```rust
/// Clears the pasteboard if nobody wrote to it since our copy. Called on lock.
pub fn clear_if_ours(&mut self) {
    if let Some(cc) = self.ours.take() {
        self.board.clear_if_unchanged(cc);
    }
```

<a id="finding-56"></a>

### Finding 56. Quitting during key replacement can leave a copied secret past its expiry

**Medium severity** · **High confidence** · Delayed revocation of clipboard contents during shutdown (CWE-459)  
Rule `delayed-clipboard-cleanup` · Source entries R13.3

The quit handler blocks the application thread while a key replacement finishes. It clears the clipboard only after that wait. Slow storage can therefore leave a recently copied value available after its deadline, even when the background worker already holds the vault and the quit handler has no dirty vault to save.

**Root cause**

Quit waits synchronously for background completion before revoking clipboard ownership, and the clipboard timer requires the same application thread to act.

**Assessment**

- Severity — One current clipboard entry can remain available to another local paste recipient after the user requested quit. The prolonged case requires overlap with final-phase key replacement and slow completion.
- Confidence — The quit hook, synchronous unbounded receive, clipboard timer callback and subsequent clear are explicit. The duration of any particular wait is unmeasured.

**Validation limits**

- The observed ordering establishes the delay mechanism. No runtime wait length was measured. Host-only and concealed clipboard protections still apply.

**Suggested fix**

Clear the owned clipboard and revoke visible session data at entry to the quit hook. Then wait for the irreversible key switch to finish so shutdown preserves both clipboard expiry and storage integrity.

**Regression tests from the checkpoint**

- Hold the final key-replacement completion pending during quit and assert that the owned clipboard has already been cleared.

#### Code evidence

**Application quit callback** · `crates/vault-app/src/main.rs:118–123`

The quit callback synchronously invokes AppState::quit.

```rust
// Covers every quit path (⌘Q, Dock, logout): save pending edits and drop the keys.
let s = state.clone();
cx.on_app_quit(move |cx| {
    s.update(cx, |s, cx| s.quit(cx));
    async {}
})
```

**Cleanup follows the wait** · `crates/vault-app/src/state.rs:1810–1813`

The clipboard-clearing lock call comes after waiting for the worker.

```rust
pub fn quit(&mut self, cx: &mut Context<Self>) {
    self.wait_for_background();
    self.lock(cx);
    self.handle_queued_password_change(cx);
```

**Final key switch** · `crates/vault-app/src/state/rotation.rs:280–285`

Final-phase replacement selects the unbounded wait.

```rust
pub(super) fn quit_wait(&self) -> QuitWait {
    let switching = self.cancel_replacement_for_lock();
    match self.busy {
        None => QuitWait::Nothing,
        Some(_) if switching => QuitWait::Unbounded,
        Some(_) => QuitWait::Bounded(super::BACKGROUND_QUIT_WAIT),
```

**Blocking completion receive** · `crates/vault-app/src/state.rs:1825–1832`

This wait occupies the application thread and has no timeout in the selected phase.

```rust
match wait {
    rotation::QuitWait::Nothing => {}
    rotation::QuitWait::Bounded(d) => {
        let _ = rx.recv_timeout(d);
    }
    rotation::QuitWait::Unbounded => {
        let _ = rx.recv();
    }
```

**Clipboard timer handoff** · `crates/vault-app/src/state/session.rs:399–403`

The running timer must update the application entity before it can clear the pasteboard.

```rust
self.clipboard_clear = Some(cx.spawn(async move |this, cx| {
    cx.background_executor().timer(ttl).await;
    this.update(cx, |this, _| this.clipboard_timer_fired(generation))
        .ok();
}));
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state.rs:1823–1832`

<a id="finding-58"></a>

### Finding 58. Default CLI output can print a complete four-digit PIN on a card item

**Medium severity** · **High confidence** · Improper masking of sensitive terminal output (CWE-201)  
Rule `improper-masking-of-sensitive-field` · Source entries R13.5

When the CLI displays a card-tagged item, it prints the last four digits of any field named Number. That rule takes precedence over the field's sensitive type. A four-digit PIN or numeric password can therefore appear in full in ordinary terminal output or a redirected log.

**Root cause**

The CLI infers permission to show a suffix from the item tag and field label before it consults the field type. For four-digit secrets the suffix is the entire credential.

**Assessment**

- Severity — A reader of ordinary command output can obtain one complete four-digit secret. The owner must open the relevant item with the CLI, and its stored field name and card tag must match. Further use of the credential depends on what it protects.
- Confidence — The formatter directly returns the digit suffix before applying the sensitive-kind mask. The get command prints that returned string regardless of the reveal flag.

**Validation limits**

- This affects individual fields meeting these conditions. It does not expose a whole card number through this branch or defeat vault unlock.

**Suggested fix**

Apply the sensitive-field mask before any card-number formatting. Show a suffix only for a recognized payment-card number field with a suitable value and length.

**Regression tests from the checkpoint**

- Check default output for a card-tagged sensitive field named Number, as well as a genuinely non-sensitive payment-card number and an explicitly revealed field.

#### Code evidence

**Sensitive core types** · `crates/vault-core/src/item.rs:108–116`

Core defines default masking for both PINs and passwords.

```rust
/// Whether a UI must mask this field's value by default: `password`, `pin`, `totp`, and every
/// unknown kind (a newer version may have added a secret kind; masking is the safe
/// default). Card numbers are an item-level rule, not a field kind, and are not covered.
/// A [`FieldKind::Section`] heading is never sensitive.
pub fn is_sensitive(self) -> bool {
    matches!(
        self,
        FieldKind::Password | FieldKind::Pin | FieldKind::Totp | FieldKind::Other
    )
```

**Concealed field import** · `crates/vault-core/src/import.rs:844–846`

An imported field can retain both its supplied label and a sensitive type.

```rust
let (name, kind, val) = match key.as_str() {
    "concealed" => (name.to_owned(), FieldKind::Password, text(v)),
    "totp" => (name.to_owned(), FieldKind::Totp, text(v)),
```

**Label and tag check** · `crates/vault-cli/src/main.rs:618–623`

After the explicit reveal branch, this branch uses the label and tag without checking the field type.

```rust
if reveal {
    return shown(raw);
}
if f.name.eq_ignore_ascii_case("number")
    && item.tags.iter().any(|t| t.eq_ignore_ascii_case("card"))
{
```

**Suffix returned before sensitive mask** · `crates/vault-cli/src/main.rs:633–643`

Four ASCII digits are printed before the ordinary sensitive-type masking branch is considered.

```rust
    if last4.len() == 4 && last4.iter().all(char::is_ascii_digit) {
        let last4 = sanitize_line(&last4.iter().collect::<String>());
        return format!(
            "\u{2022}\u{2022}\u{2022}\u{2022} \u{2022}\u{2022}\u{2022}\u{2022} \u{2022}\u{2022}\u{2022}\u{2022} {last4}"
        );
    }
    return "********".to_owned();
}
match f.kind {
    _ if f.kind.is_sensitive() => "********".to_owned(),
    _ => shown(raw),
```

**Default item display** · `crates/vault-cli/src/main.rs:1124–1126`

Get sends the resulting representation to standard output.

```rust
for f in &item.fields {
    println!("{}", field_line(item, f, *reveal, *ids));
}
```

**Other locations cited by the checkpoint**

- `crates/vault-cli/src/main.rs:621–623`
- `crates/vault-cli/src/main.rs:633–642`
- `crates/vault-cli/src/main.rs:1124–1125`

<a id="finding-60"></a>

### Finding 60. Two-Mac QA preflight can overwrite a file outside its test folder

**Medium severity** · **High confidence** · Filesystem link handling (CWE-59)  
Rule `two-mac-test-marker-file-confinement` · Source entries R16.1

The optional sync test writes a marker with shell redirection. If another writer can place a symbolic link at that entry, the test can replace the contents of a file writable by the QA operator with fixed marker text.

**Root cause**

Preflight validates the test directory, then issues an ordinary shell write to a child name. The child can already exist and name a symbolic link. Quoting the pathname leaves filesystem link resolution in effect.

**Assessment**

- Severity — A writer confined to the shared test folder can cause data loss in a file outside it. The operator must run the optional harness, the link must exist on that Mac, and operating-system write permissions apply.
- Confidence — The normal preflight call, parent-only check and truncating shell redirection are present in source. Provider behavior and actual multi-user deployment were not tested.

**Validation limits**

- No test harness, provider, or file modification was executed.

**Suggested fix**

Open a fresh marker relative to the validated directory using exclusive creation and no-follow semantics. Treat any occupied name as a failed preflight.

**Regression tests from the checkpoint**

- Check that preflight refuses an existing marker or symbolic link and preserves an unrelated sentinel file.
- Check that a new marker in an empty test directory still completes the preflight.

#### Code evidence

**Parent directory validation** · `scripts/two-mac/run.sh:699–700`

Preflight validates the configured directory. The marker file is opened later.

```bash
sh_on "$x" "test -d $(q "$(test_dir "$x")")" || die "test folder missing on $x: $(test_dir "$x")"
phys_ok "$x" || die "test folder on $x does not resolve to a folder named exactly $TEST_NAME (symlink?): $(test_dir "$x")"
```

**Preflight calls the marker check** · `scripts/two-mac/run.sh:732`

A normal test run invokes the marker check after the preflight checks.

```bash
marker_check
```

**Marker write** · `scripts/two-mac/run.sh:741–742`

This ordinary output redirection can truncate an existing target.

```bash
n="tmtest-marker-$RUNID-$x.txt"
sh_on "$x" "printf %s marker-$RUNID-$x >$(q "$(test_dir "$x")/$n")" || die "cannot write into the test folder on $x"
```

**Other locations cited by the checkpoint**

- `scripts/two-mac/run.sh:742`

<a id="finding-61"></a>

### Finding 61. Lock can report an unsaved edit as backed up when the recovery file holds a different value

**Medium severity** · **High confidence** · Incorrect recovery-state verification (CWE-670)  
Rule `unsaved-backup-divergent-field` · Source entries R16.2

When the primary save fails during lock, Vault can reuse an existing Unsaved backup that has a different note or one-time-password seed. A later modification timestamp in that backup can make it win the comparison. Vault then drops the pending edit and tells the user it was kept.

**Root cause**

`preserve_unsaved` authenticates a candidate backup and merges the live session into it. If the backup wins every conflict, `MergeReport::changed` is false. For fields without history, the backup can pass this test while lacking the live value. Reusing the path skips serialization of the live session.

**Assessment**

- Severity — Pending changes in a local vault can become unrecoverable despite a successful backup message. The primary save must fail and an authenticated, divergent Unsaved backup must already exist.
- Confidence — The snapshot selection, field conflict rule, history eligibility, early return, session drop and user notification are explicit in source. The review did not reproduce a failure on disk.

**Validation limits**

- An ordinary primary save succeeds independently of this path. Successful writes and existing backups that contain the actual edit do preserve it.

**Suggested fix**

Reuse an Unsaved backup only after verifying that it can recover the pending values and deletion state. When there is any divergence, write a separate encrypted recovery snapshot before dropping the live session.

**Regression tests from the checkpoint**

- Check that a later-stamped conflicting note in an existing Unsaved backup causes a fresh snapshot that contains the live edit.
- Check that an identical state still reuses its authenticated snapshot.

#### Code evidence

**Lock first attempts to save pending edits** · `crates/vault-app/src/state.rs:1705–1708`

A failed save can leave the pending edits in memory for the backup path.

```rust
let saved = match self.vault.as_mut() {
    Some(vault) if vault.is_dirty() => Some(vault.save()),
    _ => None,
};
```

**Snapshot reuse condition** · `crates/vault-sync/src/synced.rs:717–720`

The backup must authenticate and have the same slots. The remaining coverage check asks whether the backup changes during a merge.

```rust
let mut copy = locked.unlock_with_key(&key, self.device_id).ok()?;
let covered = copy.slots().eq(vault.slots())
    && copy.merge_from(vault).is_ok_and(|r| !r.changed());
Some((Freshness::of(&locked), covered))
```

**Merge chooses the field by timestamp** · `crates/vault-core/src/vault/merge.rs:570–577`

A later edit in the existing snapshot can win even when it contains a different value.

```rust
let pick = |o: &'a Field, t: &'a Field| -> (&'a Field, &'a Field) {
    let take_ours = match o
        .modified_at
        .cmp(&t.modified_at)
        .then_with(|| ours.device_id.cmp(&theirs.device_id))
    {
        Ordering::Greater => true,
        Ordering::Less => false,
```

**History eligibility** · `crates/vault-core/src/vault/merge.rs:68–70`

The merge keeps previous password and PIN values. An ordinary note or TOTP field can lose a conflict without recording its value.

```rust
pub(crate) fn keeps_history(kind: FieldKind) -> bool {
    matches!(kind, FieldKind::Password | FieldKind::Pin)
}
```

**Only eligible losing values enter history** · `crates/vault-core/src/vault/merge.rs:593–599`

Without a history entry or another difference, the snapshot stays unchanged even though the live value is absent.

```rust
let (kept, dropped) = pick(o, t);
fields.push(kept.clone());
if keeps_history(dropped.kind)
    && dropped.value.expose_secret() != kept.value.expose_secret()
{
    conflict_losers.push(dropped);
}
```

**Return the existing recovery path** · `crates/vault-sync/src/synced.rs:727–731`

A successful coverage check returns before the current session is serialized.

```rust
if let Some(path) = covering {
    return Ok(path);
}
let (path, durable) =
    self.snapshot_unconfirmed(&vault.serialize(), SystemTime::now(), BackupKind::Unsaved)?;
```

**Return a successful backup result** · `crates/vault-sync/src/synced.rs:636–638`

The reused path produces a successful backup result and the enclosing lock drops the live session at line 649.

```rust
let outcome = match &self.unlocked {
    Some(vault) if preserve => match self.preserve_unsaved(vault) {
        Ok(path) => LockOutcome::Snapshotted(path),
```

**Report success after the failed save** · `crates/vault-app/src/state.rs:2210–2213`

The desktop tells the user that local recovery kept the edits.

```rust
(LockOutcome::Snapshotted(_), None) => Some(Toast::window(LOCK_KEPT)),
(LockOutcome::Snapshotted(_), Some(e)) => Some(Toast::window(format!(
    "Could not save before locking ({e}). {LOCK_KEPT}"
))),
```

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/synced.rs:718–719`

<a id="finding-63"></a>

### Finding 63. Save Copy can write a decrypted attachment outside the directory selected in Finder

**Medium severity** · **High confidence** · Filesystem access control (CWE-367)  
Rule `unbound-attachment-save-directory` · Source entries R17.2

The attachment confirmation retains a pathname. If someone can replace a directory component after the user picks it, the background writer can publish the selected attachment into a different directory.

**Root cause**

Save Copy captures item, attachment, session generation and a path. Confirmation rechecks the item and session, then gives the same path to the worker. The worker resolves its parent again for creation and publication. Neither operation has the identity of the directory approved by the user.

**Assessment**

- Severity — The operation can send one selected plaintext attachment to an unintended storage system. It requires a mutable directory component and a user-confirmed save. Reading its contents additionally requires access to the resulting storage.
- Confidence — The panel result, the saved request and both filesystem operations use the pathname. The actual alternate recipient and its access depend on deployment.

**Validation limits**

- Mode 0600 limits access by other local users. Disclosure requires the redirected storage to be readable by the other party, for example through a server they operate. A stable private directory limits reachability.

**Suggested fix**

Bind the approved parent directory to a stable handle as part of the selection. Create, rename and clean up the temporary file relative to that handle, and request a new selection if the approved identity can no longer be established.

**Regression tests from the checkpoint**

- Replace the selected parent before Save Copy is confirmed. Verify that no decrypted bytes appear in the replacement directory.

#### Code evidence

**Native selection** · `crates/vault-app/src/ui.rs:618–623`

The panel hands the application a path without a stable parent handle.

```rust
pub fn pick_new_path(dir: &Path, name: &str, cx: &App) -> Task<Option<PathBuf>> {
    let rx = cx.prompt_for_new_path(dir, Some(name));
    cx.background_executor().spawn(async move {
        match rx.await {
            Ok(Ok(path)) => path,
            Ok(Err(e)) => {
```

**Saved destination** · `crates/vault-app/src/state/attachments.rs:630–638`

The session-bound request retains the path until confirmation.

```rust
let request = SaveRequest {
    item,
    id,
    name,
    path,
    lock_gen,
    epoch,
};
this.save_path_chosen(request, cx);
```

**Attachment confirmation** · `crates/vault-app/src/state/attachments.rs:692–695`

The approved path is handed to the attachment reader and writer.

```rust
}
// Before the temp exists, so a crash mid-write is swept at the next start (I-20).
self.remember_plain_dir(&request.path);
self.start_read(request.id, ReadPurpose::Save(request.path), cx);
```

**Plaintext file creation** · `crates/vault-app/src/state/attachments.rs:1156–1165`

The worker resolves the original parent name again when it creates the temporary file.

```rust
let dir = path
    .parent()
    .filter(|d| !d.as_os_str().is_empty())
    .unwrap_or(Path::new("."));
let tmp_path = crate::plain_temps::temp_path(dir, crate::plain_temps::SAVE_PREFIX);
let mut file = std::fs::OpenOptions::new()
    .write(true)
    .create_new(true)
    .mode(0o600)
    .open(&tmp_path)?;
```

**Attachment publication** · `crates/vault-app/src/state/attachments.rs:1186–1190`

The final rename uses the destination pathname again.

```rust
drop(file);
if result? {
    std::fs::rename(tmp.path(), path)?;
    tmp.published();
    Ok(true)
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/attachments.rs:682–695`
- `crates/vault-app/src/state/attachments.rs:1187–1189`

<a id="finding-66"></a>

### Finding 66. Conflicting recovery filenames can stall the desktop before the unlock screen appears

**Medium severity** · **High confidence** · Excessive filesystem work (CWE-400)  
Rule `excessive-filesystem-work` · Source entries R19.1, R20.2

A writer to a vault’s sync folder can make crash recovery repeat filesystem searches on the desktop thread when the owner opens the package. This can delay access to an otherwise intact vault, even before password entry.

**Root cause**

Recovery searches the same numbered destination range from the beginning for each collision. Per-directory enumeration limits do not bound total filesystem operations for the pass.

**Assessment**

- Severity — Disruption is confined to clients opening the affected package. The folder writer needs no vault key. Existing destinations are preserved.
- Confidence — The normal open, watcher setup and nested filesystem operations are explicit in source. Duration depends on directory contents and filesystem latency.

**Validation limits**

- No wall-clock timing or provider-specific behavior was measured.

**Suggested fix**

Reuse the available-name search across the recovery pass. Enforce a total work budget, preserve files that need another pass, and run resumable recovery outside the desktop thread.

**Regression tests from the checkpoint**

- Check that total filesystem probes stay bounded when a synthetic directory contains many collisions.
- Verify that deferred recovery preserves each file and allows the unlock screen to appear.

#### Code evidence

**Desktop watcher startup** · `crates/vault-app/src/state/sync.rs:184`

Attaching a vault starts its watcher synchronously.

```rust
if let Err(e) = vault.start_watching() {
```

**Recovery before watcher setup** · `crates/vault-sync/src/synced/reconcile.rs:65–71`

The initial recovery runs inline before the watcher starts.

```rust
pub fn start_watching(&mut self) -> Result<(), SyncError> {
    if self.watcher.is_none() {
        // Before the start-up scan, which then queues what this put back.
        self.recover_leftovers();
        self.waiting_for_blobs.clear();
        self.unreadable_conflicts.clear();
        self.watcher = Some(Watcher::start(&self.path)?);
```

**Destination selection** · `crates/vault-sync/src/discard.rs:262–268`

Each call searches the numbered destinations from the beginning.

```rust
let numbered = |from_dir: BorrowedFd<'_>, name: &OsStr| -> rustix::io::Result<PathBuf> {
    for n in 2..=MAX_NUMBERED {
        let target = format!("vault {n}.bin");
        match rename_exclusive(from_dir, name, ours.as_fd(), OsStr::new(&target)) {
            Ok(()) => return Ok(package.join(target)),
            Err(e) if e == Errno::EXIST => continue,
            Err(e) => return Err(e),
```

**Per-file recovery** · `crates/vault-sync/src/discard.rs:290–294`

Each entry awaiting a destination invokes the same search.

```rust
for name in name_taken {
    match numbered(ours.as_fd(), &name) {
        Ok(p) => out.restored.push(p),
        Err(e) => out.failed.push((package.join(&name), e.into())),
    }
```

#### Additional excerpts from contributing reviews

**Desktop waits for the unlock worker** · `crates/vault-app/src/state.rs:1368–1372`

A user’s normal password unlock waits for the sync layer to finish.

```rust
self.run_bg_timed(
    Busy::Unlocking,
    cx,
    move || {
        let result = vault.unlock(&password);
```

Source entry R20.2.

**Unlock invokes recovery before returning** · `crates/vault-sync/src/synced.rs:561–563`

The session performs recovery after the credential has been verified.

```rust
// Stale tmp cleanup runs only while unlocked (03 §1.1 "never while locked").
self.prune_stale_tmp(SystemTime::now() + self.prune_clock_offset);
self.after_unlock();
```

Source entry R20.2.

**Recovery runs before conflict processing** · `crates/vault-sync/src/synced/reconcile.rs:911–917`

This filesystem work happens before the normal candidate-processing loop.

```rust
for path in self.recover_leftovers() {
    if !self
        .pending_conflicts
        .iter()
        .any(|p| package::path_key(p) == package::path_key(&path))
    {
        self.pending_conflicts.push(path);
```

Source entry R20.2.

**Occupied original names queue separate retries** · `crates/vault-sync/src/discard.rs:284–294`

The directory entries determine which files enter the numbered-name fallback.

```rust
    match rename_exclusive(ours.as_fd(), &name, ours.as_fd(), OsStr::new(original)) {
        Ok(()) => out.restored.push(package.join(original)),
        Err(e) if e == Errno::EXIST => name_taken.push(name),
        Err(e) => out.failed.push((package.join(&name), e.into())),
    }
}
for name in name_taken {
    match numbered(ours.as_fd(), &name) {
        Ok(p) => out.restored.push(p),
        Err(e) => out.failed.push((package.join(&name), e.into())),
    }
```

Source entry R20.2.

**Each fallback scans the same candidate names** · `crates/vault-sync/src/discard.rs:262–271`

The loop starts over for each file and checks occupied names using filesystem mutations with no-replace semantics.

```rust
let numbered = |from_dir: BorrowedFd<'_>, name: &OsStr| -> rustix::io::Result<PathBuf> {
    for n in 2..=MAX_NUMBERED {
        let target = format!("vault {n}.bin");
        match rename_exclusive(from_dir, name, ours.as_fd(), OsStr::new(&target)) {
            Ok(()) => return Ok(package.join(target)),
            Err(e) if e == Errno::EXIST => continue,
            Err(e) => return Err(e),
        }
    }
    Err(Errno::EXIST)
```

Source entry R20.2.

**CLI commands use the same unlock path** · `crates/vault-cli/src/main.rs:733–736`

CLI commands that open the vault wait for the recovery pass as well.

```rust
fn open_synced(path: &Path, password: &SecretString) -> Result<SyncedVault> {
    let mut sv = SyncedVault::open(path, device_id()?, Arc::new(NoopHooks)).map_err(sync_err)?;
    sv.set_backups_dir(backups_root());
    sv.unlock(password).map_err(sync_err)?;
```

Source entry R20.2.

<a id="finding-67"></a>

### Finding 67. An imported item’s password history can stall the desktop detail view

**Medium severity** · **High confidence** · Inefficient algorithmic complexity (CWE-407)  
Rule `excessive-render-complexity` · Source entries R19.2

Opening an imported item with many fields can make the desktop repeatedly scan those fields to place password-history entries, even when history is collapsed. Repaints can repeat the work and delay other input.

**Root cause**

The read view resolves each history entry’s row again for every rendered field. Resolving a record without a field ID can scan the entire field list.

**Assessment**

- Severity — The user must import and display the item. The effect is a loss of responsiveness in that user's desktop session.
- Confidence — The importer, per-field render loop, inner ownership lookup and view refresh are visible in source. The editor shows how to compute the same mapping once.

**Validation limits**

- The source bounds input and history sizes. Actual UI latency was not measured.

**Suggested fix**

Group history entries by owning row once per render, as the editor already does, and reuse that mapping for each visible row.

**Regression tests from the checkpoint**

- Check that history ownership is resolved at most once per history entry as the number of fields grows.
- Verify identical grouping for imported history, removed fields and items without any eligible row.

#### Code evidence

**Per-field detail layout** · `crates/vault-app/src/screens/main/detail.rs:852–857`

Every field requests a history disclosure.

```rust
let mut fields: Vec<AnyElement> = Vec::with_capacity(item.fields.len() + 1);
for (ix, field) in item.fields.iter().enumerate() {
    fields.push(self.render_field(ix, field, item, now, fit, cx));
    if let Some(history) = self.render_history(item, ix, now, cx) {
        fields.push(history);
    }
```

**History filtering** · `crates/vault-app/src/screens/main/detail.rs:1155–1162`

The read view resolves every history entry before deciding whether the row has history.

```rust
fn render_history(&self, item: &Item, row: usize, now: u64, cx: &App) -> Option<AnyElement> {
    let entries: Vec<&HistoryEntry> = item
        .history
        .iter()
        .filter(|h| history_row(&item.fields, h) == Some(row))
        .collect();
    if entries.is_empty() {
        return None;
```

**Fallback row lookup** · `crates/vault-app/src/screens/main/detail.rs:1195–1196`

Resolving an unbound entry searches the fields for a password or PIN row.

```rust
.or_else(|| fields.iter().position(|f| f.kind == FieldKind::Password))
.or_else(|| fields.iter().position(|f| f.kind == FieldKind::Pin))
```

**Imported history** · `crates/vault-core/src/import.rs:967–976`

Imported records can have history entries with no field ID.

```rust
// `Hist` already holds only the ten newest values.
for (replaced_at, v) in &details.password_history.0 {
    budget.charge_history(v.expose_secret())?;
    item.history.push(HistoryEntry {
        value: SecretString::new(v.expose_secret().clone()),
        replaced_at: *replaced_at,
        // Imported history is not tied to a field id (lead decision: importers only
        // gain ids through `Field::new`, nothing else changes).
        field_id: None,
    });
```

**Existing editor implementation** · `crates/vault-app/src/screens/main/editor.rs:1608–1615`

Edit mode groups entries once per render.

```rust
// Each stored entry's row, in one pass: field index -> its entries, in item order.
let mut owned_by_row: Vec<Vec<&HistoryEntry>> = vec![Vec::new(); fields.len()];
if new_kind.is_none() {
    for h in &buffer.item.history {
        if let Some(at) = super::detail::history_row(fields, h) {
            owned_by_row[at].push(h);
        }
    }
```

<a id="finding-68"></a>

### Finding 68. Two-Mac QA can copy files outside its test folder when returning from offline mode

**Medium severity** · **High confidence** · Improper link resolution during file copy (CWE-59)  
Rule `unverified-directory-link` · Source entries R19.3

The QA runner copies the entire staged attachments directory back into the synced test package. If another writer redirects the destination attachments directory through a symbolic link, the runner can create files outside the test folder with the QA operator’s permissions.

**Root cause**

The runner treats attachment directory paths as ordinary directories and copies their entire contents. It does not bind the operation to an opened test package or verify that the destination is a real child directory. Quoting the path and skipping existing files do not establish that containment.

**Assessment**

- Severity — This affects an explicitly launched QA run. It requires another writer able to change directory entries in the test package. The copy can create files in a directory writable by the operator and skips existing files. No further effect on a receiving application was established.
- Confidence — The regular offline scenarios call the recursive copy directly. Only the primary vault bytes are checked before the copy. The external writer’s ability to introduce a directory link on the QA host depends on its filesystem or sync provider.

**Validation limits**

- No QA script, provider or filesystem copy was run. A writer must be able to change the attachment directory on a participating Mac.

**Suggested fix**

Open the package and attachment directories without following links and copy only expected regular attachment blobs relative to those handles. Fail the QA scenario before copying if either directory changes identity.

**Regression tests from the checkpoint**

- Check that changing the destination attachment directory to a link leaves a separate temporary directory untouched.
- Check that only expected regular attachment blobs are copied between valid test packages.

#### Code evidence

**Normal offline test scenario** · `scripts/two-mac/run.sh:487–491`

The test stages an offline copy, edits it and returns it to the synced package.

```bash
setup_pair Login1 || return 0
offline_begin || return 0
edit_item A Login1 --set username=alice || return 0
edit_item B Login1 --set url=https://example.org || return 0
offline_end || return 0
```

**Directory staging** · `scripts/two-mac/run.sh:132–135`

The runner copies the package’s attachment tree into scratch.

```bash
src="$(spkg "$x")"; od="$(off_dir "$x")"
step "$x goes offline: the package is copied to scratch (outside Dropbox); edits go to the copy"
sh_on "$x" "rm -rf $(q "$od") && mkdir -p $(q "$od") && cp $(q "$src/vault.bin") $(q "$od")/ && { [ ! -d $(q "$src/attachments") ] || cp -R $(q "$src/attachments") $(q "$od")/; }" ||
  { fail "could not copy the package to scratch on $x"; return 1; }
```

**Checked object** · `scripts/two-mac/run.sh:180–183`

Before copying back, the runner compares the primary vault file hashes.

```bash
if [ "$(fhash A)" != "$PRE_A" ] || [ "$(fhash B)" != "$PRE_B" ]; then
  pb_fail "the synced vault.bin changed while 'offline' (something else wrote into the test folder)"
  return 1
fi
```

**Attachment publication** · `scripts/two-mac/run.sh:187–189`

The destination directory is resolved by pathname when the recursive no-overwrite copy runs.

```bash
# blobs first (never overwriting), then the temp file the rename will use
sh_on "$x" "[ ! -d $(q "$(off_dir "$x")/attachments") ] || { mkdir -p $(q "$(spkg "$x")/attachments") && cp -Rn $(q "$(off_dir "$x")/attachments")/. $(q "$(spkg "$x")/attachments")/; }; cp $(q "$(off_dir "$x")/vault.bin") $(q "$(spkg "$x")/.vault.bin.tmp-$hx")" ||
  { pb_fail "could not prepare the temp file on $x"; return 1; }
```

**Production directory check** · `crates/vault-sync/src/package.rs:145–149`

The sync crate distinguishes real directories from symbolic links using file metadata.

```rust
pub(crate) fn check_dir(dir: &Path) -> Result<bool, SyncError> {
    match fs::symlink_metadata(dir) {
        Ok(m) if m.file_type().is_dir() => Ok(true),
        Ok(_) => Err(SyncError::UnsafePackageDir(dir.to_owned())),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(false),
```

<a id="finding-69"></a>

### Finding 69. Copying an item from a pre-rotation backup reactivates its old attachment key

**Medium severity** · **High confidence** · Retired attachment key reuse during recovery (CWE-672)  
Rule `vault.backup-copy.retired-attachment-key` · Source entries R20.1

After a vault key rotation, copying an item from an older backup can make the current vault accept replacement content for that item’s attachment from someone who holds the old key and can write to the sync folder.

**Root cause**

The viewer decrypts the backup separately and copies its item wholesale. The new item ID prevents overwriting the original item, but attachment verification still uses the per-blob key and identity from the backup. Whole-vault restore already reconciles these references against the current vault.

**Assessment**

- Severity — The integrity loss is confined to attachments whose old references the owner copies. It requires both pre-rotation key material and storage access.
- Confidence — The copy, insert, and attachment-read paths preserve and consume the same reference. The whole-vault restore explicitly enforces the missing key check.

**Validation limits**

- No runtime substitution or user interaction was exercised. The source establishes attachment integrity impact for the copied item.

**Suggested fix**

Apply the whole-vault restore’s key and attachment checks to individual item copies. Reuse an authenticated current reference or its resealed successor, and tell the user when an attachment could not be recovered.

**Regression tests from the checkpoint**

- Copy an item from a pre-rotation backup and verify that the saved references belong to the current key generation.
- Verify that same-key backups with valid current attachments still copy successfully.

#### Code evidence

**Viewer opens the selected backup with its own password** · `crates/vault-app/src/screens/backup.rs:375–381`

A previously rotated backup can still be decrypted by the owner.

```rust
let bytes = read_backup(&path).map_err(Some)?;
let locked =
    LockedVault::parse(&bytes).map_err(|e| Some(crate::state::error_text(&e)))?;
locked.unlock(&password).map_err(|e| match e {
    vault_core::VaultError::WrongPassword => None,
    other => Some(crate::state::error_text(&other)),
})
```

**Copy passes the entire backup item** · `crates/vault-app/src/screens/backup.rs:560–564`

The copied value includes the attachment references that were stored in the backup.

```rust
pub fn copy_to_current(&mut self, cx: &mut Context<Self>) -> Option<Uuid> {
    let item = self.selected_item(cx)?.clone();
    let id = self
        .state
        .update(cx, |s, cx| s.copy_item_into_vault(&item, cx));
```

**Single-item recovery gives the item a new identity** · `crates/vault-app/src/state/viewer.rs:93–98`

The clone retains the former attachment identity and key without consulting the current vault’s references.

```rust
let mut copy = item.clone();
copy.id = Uuid::new_v4();
copy.deleted_at = None;
let now = text::now_millis();
let title = copy.title.clone();
let result = self.vault.as_mut()?.edit(|v| Ok(v.insert(copy, now)));
```

**Reading the copied item selects its stored reference** · `crates/vault-sync/src/synced/attachments.rs:96–104`

The attachment ID determines the blob path and the stored reference determines the verification key.

```rust
pub fn open_attachment(&self, item: Uuid, id: Uuid) -> Result<AttachmentReader, SyncError> {
    let vault = self.unlocked.as_ref().ok_or(SyncError::Locked)?;
    let r = vault
        .get(item)
        .and_then(|i| i.attachment(id))
        .ok_or(SyncError::AttachmentNotFound { item, id })?
        .clone();
    package::check_dir(&self.attachments_dir())?;
    let path = attachments::blob_path(&self.path, id);
```

**Chunk verification uses the restored reference** · `crates/vault-core/src/attachment.rs:275–279`

The blob is verified with the restored key. Changing the item ID does not change this verification.

```rust
let aad = attachment_chunk_aad(ATTACHMENT_VERSION, vault_id, r.id, i, n);
let nonce: &[u8; NONCE_LEN] = &r.chunk_nonces[i as usize];
let pt = crypto::open(&r.key, nonce, &aad, &buf[..got]).ok_or(AttachmentError::Tampered)?;
total += pt.len() as u64;
out.write_all(&pt)?;
```

**Whole-vault restore drops unmatched references from another key** · `crates/vault-core/src/vault/restore.rs:453–458`

This recovery path preserves an authenticated current reference or requires a matching vault key before importing a backup-only reference.

```rust
for a in b.attachments.iter().filter(|a| !marked(a.id)) {
    match current_refs.get(&a.id) {
        Some(current) => attachments.push((*current).clone()),
        None if same_key => attachments.push(a.clone()),
        None => dropped.push(a.id),
    }
```

<a id="finding-70"></a>

### Finding 70. A password-typed 1Password login field can appear in the vault list

**Medium severity** · **Medium confidence** · Loss of field sensitivity during import (CWE-200)  
Rule `vault.import.1pux-password-input-visibility` · Source entries R20.3

When a 1PUX login field is marked as a password input and designated as the username, Vault imports its value as ordinary text. The desktop item list and default CLI listing can expose it without a reveal action.

**Root cause**

The login-field parser retains the value and designation while discarding its input type. A username designation then creates a text field. The list’s sensitive-field guard trusts that classification, so the complete value can appear in the list.

**Assessment**

- Severity — Exposure is confined to sensitive values in records with this combination of source attributes and to observers of an unlocked list or recipients of its output.
- Confidence — The parser, type mapping and both display paths establish this behavior for an accepted input. Repository fixtures show password and username attributes, but do not establish how often upstream exporters combine them in the same field.

**Validation limits**

- The issue requires the specific combination of attributes in an accepted archive. Its prevalence in exports generated by 1Password was not established.

**Suggested fix**

Preserve the 1PUX input type and keep a password-typed value sensitive even when it is designated as a username. Apply the same classification to desktop and CLI displays.

**Regression tests from the checkpoint**

- Import a password-typed username and verify that neither default list displays its value.
- Verify that an ordinary text username remains available in the list.

#### Code evidence

**Imported login field representation** · `crates/vault-core/src/import/model.rs:1001–1008`

Only the value and designation survive parsing.

```rust
pub(super) struct PLogin {
    pub(super) value: SStr,
    pub(super) designation: OStr,
}
lenient_struct!(PLogin {
    value = "value",
    designation = "designation",
});
```

**Imported type follows the login designation** · `crates/vault-core/src/import.rs:913–918`

The username branch selects the nonsensitive text kind irrespective of the source input type.

```rust
let (name, kind) = match lf.designation.as_str() {
    "username" => ("username", FieldKind::Text),
    "password" => ("password", FieldKind::Password),
    _ => continue,
};
push_field(&mut item, &mut names, budget, name, kind, value, None, now)?;
```

**Secondary classification and storage** · `crates/vault-core/src/import.rs:792–797`

The secondary OTP classifier receives the generated name and kind. It cannot recover an omitted password-input flag.

```rust
budget.charge_field(name, value, section, item.fields.len())?;
let kind = mask_secret(kind, name, value);
let name = names.claim(name);
let mut f = Field::new(name, kind, SecretString::new(value.to_owned()), now);
f.section = section.map(str::to_owned);
item.fields.push(f);
```

**Sensitive-field check uses the imported kind** · `crates/vault-app/src/listing.rs:227–233`

An ordinary text username passes the list’s sensitivity check.

```rust
pub fn username_field(item: &Item) -> Option<&Field> {
    item.fields
        .iter()
        // A section heading named "Username" is a heading, not the username.
        .find(|f| f.kind != FieldKind::Section && f.name.eq_ignore_ascii_case("username"))
        .filter(|f| !f.kind.is_sensitive())
        .or_else(|| item.fields.iter().find(|f| f.kind == FieldKind::Email))
```

**Desktop list returns the username** · `crates/vault-app/src/listing.rs:188–191`

The item’s subtitle contains the complete value.

```rust
pub fn subtitle(item: &Item) -> String {
    if let Some(f) = username_field(item) {
        return f.value.expose_secret().to_string();
    }
```

**Default command-line listing prints the username** · `crates/vault-cli/src/main.rs:1146–1153`

The CLI’s list path also displays the imported text username.

```rust
for item in search(vault, &q) {
    let short = &item.id.simple().to_string()[..8];
    let user = list_username(item);
    let tags = sanitize_line(&item.tags.join(","));
    let title = sanitize_line(&item.title);
    match user {
        Some(u) => println!("{short}  {title}  {u}  [{tags}]"),
        None => println!("{short}  {title}  [{tags}]"),
```

<a id="finding-71"></a>

### Finding 71. A CLI command for a deleted item UUID can read or change another item

**Medium severity** · **High confidence** · Incorrect object selection (CWE-706)  
Rule `object-selection.uuid-title-fallback` · Source entries R21.1, R23.1

A CLI user or script that retains an item’s full UUID can receive a different item’s credentials, or change that item, after the original is deleted. This requires a live item whose title matches the requested UUID. An imported login can supply that title while retaining its own fresh UUID.

**Root cause**

CSV import assigns a new ID while preserving the supplied title. `find_item` tries an exact UUID first, but a missing or deleted item falls through to a search over live titles. A single title match returns that item's UUID. `get`, `totp`, `edit` and `rm` then consume the returned record. The resolver’s own ambiguity message directs callers to supply the full UUID, so scripts have grounds to rely on that identifier.

**Assessment**

- Severity — The fallback compromises the integrity of a credential lookup or mutation within one authenticated vault. It requires a known UUID, an accepted matching title and a later operation after the original is no longer live.
- Confidence — The import, live-item filter, title fallback and command consumers are explicit in source. The existing collision test covers a live UUID. Runtime execution was outside the scan.

**Suggested fix**

Treat a syntactically complete UUID as an ID-only selector. Return a missing or deleted item error when it does not resolve to a live record. Provide an explicit title selector if UUID-shaped titles need to remain addressable.

**Regression tests from the checkpoint**

- With a deleted original and one live UUID-shaped title, verify that `get`, `totp`, `edit` and `rm` by full ID all fail and the live item stays intact.
- Verify that a live full UUID still resolves and ordinary titles still work.

#### Code evidence

**The CSV sets an item title** · `crates/vault-core/src/import.rs:569–573`

The imported title becomes the title of a newly created login.

```rust
let title = strip_formula_guard(rec.get(title_col).unwrap_or(""));
budget.charge(title)?;
budget.charge_tag(TAG_LOGIN, 0)?;
let mut item = Item::new(title, device_id, now);
add_template_tag(&mut item, TAG_LOGIN);
```

**The import has its own identity** · `crates/vault-core/src/item.rs:449–453`

The imported item gets a fresh random UUID independent of its title.

```rust
pub fn new(title: impl Into<String>, device_id: Uuid, now: Millis) -> Self {
    Self {
        id: Uuid::new_v4(),
        title: title.into(),
        deleted_at: None,
```

**Record IDs are stored outside ciphertext** · `crates/vault-core/src/format.rs:1943–1949`

Knowing the referenced ID does not require the vault decryption key if the encrypted file is readable.

```rust
vec![
    ("t", text(RECORD_ITEM)),
    ("id", bytes(self.id.as_bytes())),
    ("modified_at", Value::from(self.modified_at)),
    ("nonce", bytes(&self.nonce)),
    ("ct", bytes(&self.ct)),
],
```

**A missing live UUID falls through to title lookup** · `crates/vault-cli/src/main.rs:678–688`

The UUID branch only returns when the referenced item is live. Otherwise the same argument becomes a title search.

```rust
fn find_item(vault: &UnlockedVault, key: &str) -> Result<Uuid> {
    if let Ok(id) = key.parse::<Uuid>()
        && vault.get(id).is_some_and(|i| !i.is_deleted())
    {
        return Ok(id);
    }
    let lower = key.to_lowercase();
    let by_title: Vec<&Item> = vault
        .items()
        .filter(|i| i.title.to_lowercase() == lower)
        .collect();
```

**One title match is accepted** · `crates/vault-cli/src/main.rs:714–718`

With the original item absent from the live set, a lone matching title selects its item's real UUID.

```rust
match (by_title.as_slice(), by_prefix.as_slice()) {
    ([t], [p]) if t.id == p.id => Ok(t.id),
    ([], []) => bail!("no item matches \"{shown}\""),
    ([one], []) | ([], [one]) => Ok(one.id),
    (t, []) => bail!("ambiguous title \"{shown}\"; candidates:\n{}", ids(t)),
```

**The code comes from the resolved record** · `crates/vault-cli/src/main.rs:1262–1268`

The TOTP command takes its seed from the record selected by the shared resolver.

```rust
let sv = open_cli(&cli)?;
let vault = sv.vault().context("vault is locked")?;
let item = vault
    .get(find_item(vault, id_or_title)?)
    .context("item vanished")?;
let field = totp_field(item).context("item has no totp field")?;
let raw = field.value.expose_secret();
```

**The CLI persists edits on the resolved record** · `crates/vault-cli/src/main.rs:1192–1197`

The edit and save use the alternative UUID. The CLI reports that ID after applying the edit.

```rust
let mut sv = open_synced(&path, &pw)?;
let item = synced_item(&sv, &a.id_or_title)?;
sv.edit(|v| edit::apply(v, item, &plan, now_millis()))
    .map_err(sync_err)??;
save_and_warn(&mut sv)?;
println!("updated {item}");
```

**Deletion also uses the selected UUID** · `crates/vault-cli/src/main.rs:1252–1259`

The CLI tombstones the resolved record and saves the change.

```rust
Cmd::Rm { id_or_title } => {
    let mut sv = open_cli(&cli)?;
    let id = synced_item(&sv, id_or_title)?;
    sv.edit(|v| v.delete(id, now_millis()))
        .map_err(sync_err)?
        .map_err(anyhow::Error::from)?;
    save_and_warn(&mut sv)?;
    println!("deleted {id}");
```

#### Additional excerpts from contributing reviews

**Imported record names** · `crates/vault-core/src/import.rs:568–573`

An imported item receives its title from the selected CSV column. Its separate UUID is generated by Item::new.

```rust
budget.reserve_item()?;
let title = strip_formula_guard(rec.get(title_col).unwrap_or(""));
budget.charge(title)?;
budget.charge_tag(TAG_LOGIN, 0)?;
let mut item = Item::new(title, device_id, now);
add_template_tag(&mut item, TAG_LOGIN);
```

Source entry R23.1.

**Selection of a sole title match** · `crates/vault-cli/src/main.rs:713–717`

The only matching title is accepted even if its item has a different UUID.

```rust
let shown = sanitize_line(key);
match (by_title.as_slice(), by_prefix.as_slice()) {
    ([t], [p]) if t.id == p.id => Ok(t.id),
    ([], []) => bail!("no item matches \"{shown}\""),
    ([one], []) | ([], [one]) => Ok(one.id),
```

Source entry R23.1.

**Edit uses the resolved item** · `crates/vault-cli/src/main.rs:1193–1197`

The resolved UUID determines the item that receives and persists a requested update.

```rust
let item = synced_item(&sv, &a.id_or_title)?;
sv.edit(|v| edit::apply(v, item, &plan, now_millis()))
    .map_err(sync_err)??;
save_and_warn(&mut sv)?;
println!("updated {item}");
```

Source entry R23.1.

**Other locations cited by the checkpoint**

- `crates/vault-cli/src/main.rs:679–688`
- `crates/vault-cli/src/main.rs:714–721`
- `crates/vault-cli/src/main.rs:1112–1116`
- `crates/vault-cli/src/main.rs:713–721`
- `crates/vault-cli/src/main.rs:1112–1115`
- `crates/vault-cli/src/main.rs:1252–1267`
- `crates/vault-cli/src/main.rs:895–898`

<a id="finding-73"></a>

### Finding 73. A changed source file can stall custom-icon selection or CLI attachment import

**Medium severity** · **High confidence** · File type checked before use (CWE-367)  
Rule `file-type-check-before-blocking-open` · Source entries R22.2, R23.2

Choosing an item icon from a shared writable folder can leave the desktop unable to reopen after locking. The CLI attachment-add command can also hang after unlocking the vault. Both operations check a pathname before a later blocking open.

**Root cause**

The icon picker checks the path, transfers the vault into a worker, and checks the path again immediately before opening it. Neither path check binds the opened object. A blocking open can stall before the descriptor check. CLI attachment add makes the same assumption across its metadata check and the later open.

**Assessment**

- Severity — A writer to the selected directory can cause sustained loss of access within one desktop session or CLI process. The user must select an affected path. Restarting the process releases it.
- Confidence — The check, open, and ordering of vault ownership are explicit in both paths. Actual scheduling and the selected filesystem determine whether the race occurs.

**Validation limits**

- Requires a filesystem supporting blocking special files and another party able to change the selected entry. No runtime race was exercised or credential disclosure established.
- The supplied findings already cover the ordinary desktop attachment picker and QR image route. This report adds the item-icon picker and CLI input path.

**Suggested fix**

Open each selected input once in nonblocking mode, apply the route’s symlink policy, and verify regular-file type and size from that descriptor. Reuse it for all reads. Finish input preparation before taking ownership of the unlocked vault where practical.

**Regression tests from the checkpoint**

- Verify the icon picker and CLI reject a nonregular replacement promptly and leave desktop unlock available.
- Check ordinary images and attachments still import from the verified descriptor within their byte limits.

#### Code evidence

**The selected icon path is checked before work starts** · `crates/vault-app/src/state/icon_images.rs:520–525`

A successful path check lets the job take ownership of the unlocked vault.

```rust
if let Err(refusal) = check_regular_file(&path) {
    return self.show_toast(refusal.message(), cx);
}
let Some(mut vault) = self.take_vault() else {
    return;
};
```

**Image preparation runs in the vault-owning worker** · `crates/vault-app/src/state/icon_images.rs:532–537`

The task waits for the selected file before it can add the prepared image or return the vault.

```rust
self.run_bg_cx(
    Busy::Attaching,
    cx,
    move || {
        let result = read_and_prepare(&path).and_then(|png| {
            let image = icon_image::decode_stored(&png).ok().map(render_image);
```

**Regular-file verification occurs after a blocking open** · `crates/vault-app/src/state/icon_images.rs:611–616`

The path can change between the metadata check and the open. The descriptor check runs only after open returns.

```rust
// Checked again here: the path may have been swapped since the main-thread check.
check_regular_file(path).map_err(refuse)?;
let file = std::fs::File::open(path).map_err(|_| refuse(Refusal::Unreadable))?;
// And the file actually opened is a regular file (fstat on the open descriptor).
if !file.metadata().is_ok_and(|m| m.is_file()) {
    return Err(refuse(Refusal::Unreadable));
```

**New unlock requests wait for the busy operation** · `crates/vault-app/src/state.rs:1357–1362`

While the image task retains the vault and the busy state remains set, the user cannot reopen the session.

```rust
pub fn unlock(&mut self, password: SecretString, cx: &mut Context<Self>) {
    if self.busy.is_some() || !self.locked {
        return;
    }
    let Some(mut vault) = self.take_vault() else {
        return;
```

**CLI attachment input begins with a pathname check** · `crates/vault-cli/src/main.rs:882–887`

The CLI checks an input file’s metadata, retaining only the path and its reported size.

```rust
let meta = fs::metadata(src).with_context(|| format!("reading {}", src.display()))?;
if !meta.is_file() {
    bail!("{} is not a regular file", src.display());
}
if meta.len() > MAX_ATTACHMENT_SIZE {
    bail!("file is larger than 100 MB");
```

**The CLI opens the attachment source after vault unlock** · `crates/vault-cli/src/main.rs:894–899`

This opens the path again in blocking mode while the CLI owns an unlocked vault.

```rust
let mut sv = open_synced(&path, &pw)?;
let item = synced_item(&sv, item)?;
let file = fs::File::open(src).with_context(|| format!("opening {}", src.display()))?;
let id = sv
    .add_attachment(item, &name, file, meta.len(), now_millis())
    .map_err(sync_err)?;
```

**The existing capped reader opens nonblocking and checks its descriptor** · `crates/vault-sync/src/synced.rs:1794–1803`

Vault already has a descriptor-based read pattern that refuses special files without waiting on them.

```rust
let mut file = fs::OpenOptions::new()
    .read(true)
    .custom_flags(OFlags::NONBLOCK.bits() as i32)
    .open(path)?;
let meta = file.metadata()?;
if !meta.is_file() {
    return Err(std::io::Error::new(
        ErrorKind::InvalidInput,
        "not a regular file",
    ));
```

#### Additional excerpts from contributing reviews

**CLI validates the pathname** · `crates/vault-cli/src/main.rs:882–888`

The regular-file and size checks use metadata for the chosen name.

```rust
let meta = fs::metadata(src).with_context(|| format!("reading {}", src.display()))?;
if !meta.is_file() {
    bail!("{} is not a regular file", src.display());
}
if meta.len() > MAX_ATTACHMENT_SIZE {
    bail!("file is larger than 100 MB");
}
```

Source entry R23.2.

**CLI opens the name after unlocking** · `crates/vault-cli/src/main.rs:894–898`

The later blocking open can refer to a different object from the one already checked.

```rust
let mut sv = open_synced(&path, &pw)?;
let item = synced_item(&sv, item)?;
let file = fs::File::open(src).with_context(|| format!("opening {}", src.display()))?;
let id = sv
    .add_attachment(item, &name, file, meta.len(), now_millis())
```

Source entry R23.2.

**Existing nonblocking descriptor validation** · `crates/vault-sync/src/synced.rs:1794–1801`

A sibling reader opens nonblocking and checks the resulting descriptor before using it.

```rust
let mut file = fs::OpenOptions::new()
    .read(true)
    .custom_flags(OFlags::NONBLOCK.bits() as i32)
    .open(path)?;
let meta = file.metadata()?;
if !meta.is_file() {
    return Err(std::io::Error::new(
        ErrorKind::InvalidInput,
```

Source entry R23.2.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/icon_images.rs:612–615`
- `crates/vault-app/src/state/icon_images.rs:609–616`
- `crates/vault-cli/src/main.rs:882–898`
- `crates/vault-app/src/state/icon_images.rs:520–536`

<a id="finding-75"></a>

### Finding 75. Displaying an imported item with many password warnings can repeatedly stall the desktop

**Medium severity** · **High confidence** · Uncontrolled resource consumption (CWE-407)  
Rule `quadratic-field-warning-lookup` · Source entries R25.1, R28.1

Opening a 1Password item with many flagged fields makes Vault scan every warning for every displayed field. The work repeats on redraw, even when the audit is already cached and the item has no password history.

**Root cause**

The 1Password importer preserves concealed section fields. `audit` caches the strength computation but keeps an individual warning for every affected field. `render_item` then calls `render_field` for each row, and `render_field` searches all warnings for that item. An item with F rows and W warnings costs F × W field-ID comparisons per render.

**Assessment**

- Severity — An outside file supplier can cause repeatable foreground processing delays on one user's desktop after the user imports and views the item. The field count and per-item scope bound the impact.
- Confidence — The parser limit, per-field warning generation and nested traversal are explicit in source. The operation count follows directly from those loops. The delay on a particular Mac was not measured.

**Validation limits**

- No runtime timing, lock-delay duration or process termination was established.

**Suggested fix**

Index each item's warnings by field ID when the audit completes, or group them once before rendering the rows. Use the same lookup for the live, pinned and backup detail views.

**Regression tests from the checkpoint**

- Instrument warning lookups in a large item with many flagged fields and empty history. Verify that doubling the number of fields and warnings increases total lookups linearly and preserves each warning on the correct field.

**Additional source-review check**

Verify that a field can still show both weak and reused warnings in their original order.

#### Code evidence

**Imported concealed field** · `crates/vault-core/src/import.rs:844–846`

The archive controls the section values. Each concealed value becomes a password field that the local auditor inspects.

```rust
let (name, kind, val) = match key.as_str() {
    "concealed" => (name.to_owned(), FieldKind::Password, text(v)),
    "totp" => (name.to_owned(), FieldKind::Totp, text(v)),
```

**Per-item import limit** · `crates/vault-core/src/import.rs:103–105`

The parser permits thousands of fields on one item, bounding the field count independently of how often the renderer scans warnings.

```rust
/// Most fields one imported item may hold. A real item has a dozen; the reviewer's hostile
/// shapes held hundreds of thousands. Second line behind the byte budget (M-07).
pub(crate) const MAX_FIELDS_PER_ITEM: usize = 10_000;
```

**Warnings for individual fields** · `crates/vault-app/src/audit.rs:160–170`

The strength score is reused across equal values, but every weak field gets a separate warning keyed by its field ID.

```rust
for (field, value) in passwords(item) {
    // Every value was entered by the first pass.
    let seen = by_value.entry(value).or_default();
    let bits = *seen.bits.get_or_insert_with(|| strength_bits(value));
    let count = seen.ids.len();
    if bits < WEAK_BELOW_BITS {
        found.push(FieldIssue {
            field,
            issue: Issue::Weak { bits },
        });
    }
```

**Detail row traversal** · `crates/vault-app/src/screens/main/detail.rs:852–855`

A render invokes the field renderer once for each row in the selected item.

```rust
let mut fields: Vec<AnyElement> = Vec::with_capacity(item.fields.len() + 1);
for (ix, field) in item.fields.iter().enumerate() {
    fields.push(self.render_field(ix, field, item, now, fit, cx));
    if let Some(history) = self.render_history(item, ix, now, cx) {
```

**Warning lookup for one row** · `crates/vault-app/src/screens/main/detail.rs:1063–1075`

Both live and backup views retrieve the item's complete warning list and compare its entries against the current row's ID.

```rust
let live;
let all: &[FieldIssue] = match self.source {
    ItemSource::Backup(issues) => issues.get(&item.id).map_or(&[], Vec::as_slice),
    ItemSource::Live => {
        live = self.state.read(cx);
        live.listing.issues(item.id)
    }
};
let issues: Vec<FieldIssue> = all
    .iter()
    .filter(|fi| fi.field == field.id)
    .copied()
    .collect();
```

**Scheduled detail redraw** · `crates/vault-app/src/screens/main.rs:350–359`

While the displayed item has a one-time-code field the main window requests another render each second. Ordinary redraws also repeat the lookups.

```rust
loop {
    let to_next_second = 1000 - text::now_millis() % 1000;
    cx.background_executor()
        .timer(Duration::from_millis(to_next_second + 5))
        .await;
    let alive = this.update(cx, |this, cx| {
        if detail::shows_totp(this.state.read(cx)) {
            cx.notify();
        }
    });
```

#### Additional excerpts from contributing reviews

**Per-item import limit** · `crates/vault-core/src/import.rs:105`

An accepted item can contain up to 10,000 fields, subject to the aggregate import limits.

```rust
pub(crate) const MAX_FIELDS_PER_ITEM: usize = 10_000;
```

Source entry R28.1.

**Desktop import applies items** · `crates/vault-app/src/state/transfer.rs:412–417`

A successful import installs these fields into the unlocked vault.

```rust
let result = vault.edit(|v| {
    for item in items {
        v.insert(item, now);
    }
    Ok(())
});
```

Source entry R28.1.

**Warnings attach to individual fields** · `crates/vault-app/src/audit.rs:160–169`

The score cache avoids recomputing a value’s strength. Each affected field still adds an entry to the item’s warning list.

```rust
for (field, value) in passwords(item) {
    // Every value was entered by the first pass.
    let seen = by_value.entry(value).or_default();
    let bits = *seen.bits.get_or_insert_with(|| strength_bits(value));
    let count = seen.ids.len();
    if bits < WEAK_BELOW_BITS {
        found.push(FieldIssue {
            field,
            issue: Issue::Weak { bits },
        });
```

Source entry R28.1.

**Retrieve all warnings on the item** · `crates/vault-app/src/screens/main/detail.rs:1064–1070`

Both live and backup views retrieve the full item-level warning slice.

```rust
let all: &[FieldIssue] = match self.source {
    ItemSource::Backup(issues) => issues.get(&item.id).map_or(&[], Vec::as_slice),
    ItemSource::Live => {
        live = self.state.read(cx);
        live.listing.issues(item.id)
    }
};
```

Source entry R28.1.

**Search every warning for each row** · `crates/vault-app/src/screens/main/detail.rs:1071–1075`

Filtering this slice to completion for every row repeats the same comparisons throughout each render.

```rust
let issues: Vec<FieldIssue> = all
    .iter()
    .filter(|fi| fi.field == field.id)
    .copied()
    .collect();
```

Source entry R28.1.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/audit.rs:160–175`
- `crates/vault-app/src/audit.rs:163–169`

<a id="finding-78"></a>

### Finding 78. A local settings change can disable Touch ID on another Mac

**Medium severity** · **High confidence** · Unverified ownership of a device credential (CWE-345)  
Rule `unverified-device-enrollment-revocation` · Source entries R29.1

On the next password unlock, Vault can remove another Mac’s Touch ID slot from the shared vault using a slot ID from this Mac’s settings. The affected Mac must use the master password and re-enroll Touch ID.

**Root cause**

Vault takes the cleanup flag and slot identifier from a local policy record. After password authentication it checks that the record belongs to the vault and the target has the enclave type. Neither check establishes that this Mac enrolled that particular slot. The same removal helper serves an explicit request to disable Touch ID on this Mac.

**Assessment**

- Severity — A writer confined to one Mac’s settings can cause a persistent authentication configuration change on a peer. Password unlock remains available, and item contents stay encrypted.
- Confidence — The settings read, cleanup, slot-type check, removal and save are explicit in source. Operation on actual enrolled hardware was not tested.

**Validation limits**

- Requires the ability to alter the account’s local settings before they load and visibility of the target enclave slot. A sync-folder writer alone cannot modify the local settings.
- Requires a later successful password unlock, or explicit password-confirmed disable, and propagation of the saved header to the affected Mac.

**Suggested fix**

Bind the device’s enclave slot ID to authenticated enrollment state when enabling Touch ID. Verify that binding before every revocation. If the binding is unavailable or invalid, require re-enrollment and preserve the shared header.

**Regression tests from the checkpoint**

- With two enrolled Macs, exercise automatic cleanup and explicit disable after the local record’s slot ID changes. Both paths must preserve the peer’s slot.
- Verify that normal cleanup of an authenticated local enrollment still succeeds.

#### Code evidence

**Enrollment read from local settings** · `crates/vault-app/src/state/touch_id.rs:390–397`

The settings entry supplies both the enclave slot selected for cleanup and a reason to run it.

```rust
let policy = self
    .vault_id
    .and_then(|id| self.settings.touch_id.get(&id))
    .map(|t| PolicyCheck {
        slot: t.slot_id,
        tag: t.tag,
        stale: t.stale || !self.touch.enrolled || self.touch.biometry_changed,
        suspect: self.touch.suspect,
```

**Automatic cleanup on a successful password unlock** · `crates/vault-app/src/state.rs:2096–2101`

A routine password unlock supplies authority to change the vault.

```rust
let opened = vault.on_disk_freshness();
// L-39: the vault just opened, judged against the stored Touch ID entry.
let session = local_of(vault);
// A stale Touch ID setup of this vault goes now, while the password is fresh (04 §2);
// another file's setup is never touched.
let cleaned = touch_id::clean_stale(vault, &*env.bio, &env.check, session);
```

**Vault-level ownership permits cleanup** · `crates/vault-app/src/state/touch_id.rs:285–288`

The claim establishes which vault owns the settings entry. It does not identify which device owns the selected slot.

```rust
if !check.claim(session)?.owns() || !(p.stale || p.suspect && gone()) {
    return None;
}
Some(remove_enrollment(vault, bio, check.vault_id?, p.slot).map_err(|e| e.to_string()))
```

**Remove an enclave slot from the shared vault** · `crates/vault-app/src/state/touch_id.rs:208–216`

Any matching enclave slot passes. Its removal is saved to the vault shared by the Macs.

```rust
let present = vault.vault().is_some_and(|v| {
    v.slots()
        .any(|(id, kind)| id == slot && kind == SlotKind::Enclave)
});
if !present {
    return Ok(());
}
vault.edit(|v| v.remove_slot(slot, crate::text::now_millis()))??;
vault.save()
```

**Settings toggle uses the same slot selector** · `crates/vault-app/src/state/touch_id.rs:765–768`

The explicit disable action also selects its target from the local entry.

```rust
pub fn disable_touch_id(&mut self, password: SecretString, cx: &mut Context<Self>) {
    let (Some(vault_id), Some(slot)) = (self.vault_id, self.owned_policy().map(|p| p.slot_id))
    else {
        return;
```

**Password confirmation reaches the same removal** · `crates/vault-app/src/state/touch_id.rs:779–780`

The password confirms the user can change the vault. The target still comes from local settings.

```rust
vault.unlock(&password).map_err(Failure::refused)?;
remove_enrollment(vault, &*bio, vault_id, slot).map_err(Failure::Save)
```

**Fields covered by the policy MAC** · `crates/vault-app/src/state/touch_seal.rs:53–62`

The authenticated policy includes password slot IDs. It omits the device’s enrolled enclave slot ID.

```rust
pub struct PolicyMessage<'a> {
    pub vault_id: Uuid,
    pub key_epoch: u64,
    pub last_password_unlock_at: u64,
    pub failed_attempts: u32,
    pub boot_time: Option<u64>,
    pub password_changed: bool,
    pub password_slots: &'a [Uuid],
    pub salt_sha256: &'a [u8; 32],
}
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/touch_id.rs:389–397`
- `crates/vault-app/src/state/touch_id.rs:765–780`

<a id="finding-79"></a>

### Finding 79. A title edit after rollback can erase the backup containing a newer password

**Medium severity** · **High confidence** · Insufficient verification before deleting recovery data (CWE-345)  
Rule `incomplete-snapshot-content-coverage` · Source entries R29.2, R30.2, R31.1, R32.2

If a sync provider replays an older vault and the user renames the affected entry, the next snapshot can have a newer item timestamp while retaining the older password. During retention, Vault can then delete the only Mac-local snapshot that contains the newer password.

**Root cause**

A title change advances the item’s modification time even though the password field retains its previous value and timestamp. The retention check reduces each authenticated snapshot to its item IDs and outer timestamps. A later time on the same ID therefore suffices to classify a divergent snapshot as covering the password change and permit deletion.

**Assessment**

- Severity — A writer of synchronized ciphertext can cause loss of a credential from a separate local recovery store. The outcome requires a subsequent same-item edit and a retention decision that puts the snapshots in competition.
- Confidence — The working tree shows independent field updates, item restamping, the summary comparison and deletion. The repository regression uses different item IDs. This review did not execute it.

**Validation limits**

- Requires an authentic earlier primary, subsequent use of the replayed state, and a retention bucket with an eligible replacement. Permanent loss requires the deleted snapshot to be the last copy containing the newer value.
- The desktop can warn about a stale primary. Its warning is independent of the sync library’s retention comparison.

**Suggested fix**

Before pruning a divergent record, verify that the retained snapshot covers its authenticated field and attribute changes. Preserve the snapshot whenever the comparison cannot establish coverage.

**Regression tests from the checkpoint**

- Keep the snapshot holding a password change after a rollback and a later title change to the same entry.
- Continue to prune snapshots whose contents are provably covered, within the existing authentication and read budgets.

#### Code evidence

**Title changes independently of the password** · `crates/vault-app/src/state/edit.rs:594–600`

A user can edit the title of a rolled-back entry while retaining its older password.

```rust
let title_changed = item.title != original.title;
let tags_changed = item.tags != original.tags;
let icon_changed = item.icon != original.icon;
v.update(id, now, |it| {
    if title_changed {
        it.title = item.title;
    }
```

**Only changed field contents receive a new stamp** · `crates/vault-core/src/vault.rs:979–983`

An unchanged password field keeps its earlier stamp.

```rust
if field.modified_at == prev.modified_at
    && !merge::field_content_eq(field, prev)
{
    field.modified_at = stamp(now, prev.modified_at);
}
```

**Record summary used by retention** · `crates/vault-core/src/vault.rs:263–266`

The summary passed to retention contains the item ID and overall modification time. Field identity and version are absent.

```rust
/// Plaintext `(id, modified_at)` of every item record, in file order.
pub fn item_summaries(&self) -> impl Iterator<Item = (Uuid, Millis)> + '_ {
    self.file.items.iter().map(|r| (r.id, r.modified_at))
}
```

**Authenticated snapshot reduced to a summary** · `crates/vault-sync/src/backup.rs:730–735`

After checking the file identity, retention collects those summaries from each snapshot.

```rust
let bytes = crate::synced::read_package_entry_capped(&info.path).ok()?;
if FileStamp::of(&info.path) != Some(stamp) {
    return None;
}
let locked = LockedVault::parse(&bytes).ok()?;
Some(Arc::new(locked.item_summaries().collect()))
```

**Coverage comparison uses the outer item clock** · `crates/vault-sync/src/backup.rs:810–813`

A later edit to any attribute makes the record pass, even if its password is older.

```rust
fn holds_all(holder: &HashMap<Uuid, u64>, lost: &HashMap<Uuid, u64>) -> bool {
    lost.iter()
        .all(|(id, at)| holder.get(id).is_some_and(|h| h >= at))
}
```

**Coverage authorizes deletion** · `crates/vault-sync/src/backup.rs:1232–1240`

If the selected holder passes for all records, Vault deletes the local snapshot that contained the newer password.

```rust
let covered = holders
    .iter()
    .all(|&w| pairs_of(w, &mut budget).is_some_and(|h| holds_all(&h, &lost)));
if !covered {
    tracing::debug!(path = %path.display(), "kept a snapshot holding records its bucket holder lacks");
    continue;
}
match fs::remove_file(path) {
    Ok(()) => deleted += 1,
```

**Backup after a durable save** · `crates/vault-sync/src/synced.rs:882–886`

Ordinary saved edits can produce a new snapshot.

```rust
durable?;
self.dirty = false;
self.dirty_from_corrupt = false;
self.maybe_backup(&bytes);
self.orphan_cleanup(false);
```

**New snapshot triggers local pruning** · `crates/vault-sync/src/synced.rs:1130–1134`

Snapshot creation schedules the coverage check under the session’s vault key.

```rust
// Retention deletes only snapshots that authenticate under our key, on holders that
// do (L-04, L-50): needs the key.
let retained = self.with_authentication(|expect| {
    backup::apply_retention(&dir, expect, now, self.retention_multiplier, &path)
});
```

#### Additional excerpts from contributing reviews

**Snapshot comparison uses item summaries** · `crates/vault-sync/src/backup.rs:734–735`

Each authenticated record contributes its ID and whole-item modification time. The password's independent revision does not enter the comparison.

```rust
let locked = LockedVault::parse(&bytes).ok()?;
        Some(Arc::new(locked.item_summaries().collect()))
```

Source entry R30.2.

**Retention removes the displaced snapshot** · `crates/vault-sync/src/backup.rs:1239`

After every bucket holder passes the comparison at lines 1232–1237, the local recovery copy is eligible for deletion.

```rust
match fs::remove_file(path) {
```

Source entry R30.2.

**Edits preserve timestamps of untouched fields** · `crates/vault-core/src/vault.rs:976–984`

A title edit can leave the password and its field timestamp at the older value.

```rust
for field in &mut item.fields {
    match before.field_by_id(field.id) {
        Some(prev) => {
            if field.modified_at == prev.modified_at
                && !merge::field_content_eq(field, prev)
            {
                field.modified_at = stamp(now, prev.modified_at);
            }
        }
```

Source entry R31.1.

**The edit advances the timestamp for the entire item** · `crates/vault-core/src/vault.rs:2806–2809`

The separate item timestamp includes the edit floor. The finished timestamp is assigned to the item at line 2824.

```rust
let mut latest = item.modified_at.max(floor);
for field in &item.fields {
    latest = latest.max(field.modified_at);
}
```

Source entry R31.1.

**Unsaved recovery already checks what merging would add** · `crates/vault-sync/src/synced.rs:724–727`

The adjacent recovery mechanism opens the authenticated snapshot and compares its actual logical content using a merge.

```rust
let mut copy = locked.unlock_with_key(&key, self.device_id).ok()?;
let covered = copy.slots().eq(vault.slots())
    && copy.merge_from(vault).is_ok_and(|r| !r.changed());
Some((Freshness::of(&locked), covered))
```

Source entry R31.1.

**An edit changes the selected field** · `crates/vault-core/src/vault.rs:1106–1107`

An edit to another field on a divergent revision leaves the credential in that revision at its previous value.

```rust
let previous = std::mem::replace(&mut field.value, value);
field.modified_at = at;
```

Source entry R32.2.

**The same edit also advances the parent item** · `crates/vault-core/src/vault.rs:1116–1117`

The parent timestamp can advance while a different field remains older.

```rust
restamp(item, item_floor, device_id);
Ok(())
```

Source entry R32.2.

**Ordinary snapshot creation runs retention** · `crates/vault-sync/src/synced.rs:1129–1134`

A routine snapshot in a password-authenticated session can initiate the deletion.

```rust
self.emit(SyncEvent::BackupTaken(path.clone()));
// Retention deletes only snapshots that authenticate under our key, on holders that
// do (L-04, L-50): needs the key.
let retained = self.with_authentication(|expect| {
    backup::apply_retention(&dir, expect, now, self.retention_multiplier, &path)
});
```

Source entry R32.2.

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/backup.rs:810–812`
- `crates/vault-sync/src/backup.rs:1232–1239`
- `crates/vault-core/src/vault.rs:1106–1116`

<a id="finding-80"></a>

### Finding 80. Running the macOS tests can leave a copied vault password on the clipboard after expiry or lock

**Medium severity** · **High confidence** · Retention of sensitive clipboard contents (CWE-226)  
Rule `sensitive-clipboard-retention` · Source entries R30.1

The macOS pasteboard tests capture and rewrite the developer’s existing clipboard text. If Vault supplied the original password, the rewritten copy remains pasteable after Vault’s expiry timer fires or the vault locks, until a later clipboard change removes it.

**Root cause**

The test guard saves the user’s actual text on entry. Its destructor writes that text back as a new pasteboard item. Vault correctly retains its original ownership token, so it leaves the restored password alone.

**Assessment**

- Severity — Exposure is bounded to one clipboard item on a developer Mac. It requires the tests to run while the item is present and a subsequent reader or paste to disclose it.
- Confidence — The test cleanup and production change-count checks directly establish the ownership mismatch. Whether any developer had a sensitive clipboard item or pasted it afterward is unknown.

**Validation limits**

- No macOS test was executed and no clipboard was accessed. The normal shipping app does not run the test guard.

**Suggested fix**

Inject a uniquely named private NSPasteboard into the integration tests. Populate it with synthetic data and release it at teardown. Keep the production change-count guard.

**Regression tests from the checkpoint**

- Check that both integration tests leave a general-pasteboard sentinel and its original change count unchanged, using only synthetic text in an isolated test session.

#### Code evidence

**Test captures current clipboard text** · `crates/vault-macos/tests/pasteboard.rs:22–23`

Both integration tests call this helper against the developer’s general pasteboard.

```rust
text: Clipboard::read_string(),
            concealed: Clipboard::has_concealed_type(),
```

**Cleanup makes a fresh clipboard write** · `crates/vault-macos/tests/pasteboard.rs:32–34`

Rewriting a concealed password gives it a new pasteboard change count. The test discards the returned count.

```rust
Some(s) if self.concealed => {
                let _ = Clipboard::write_concealed(&SecretString::new(s));
            }
```

**Production cleanup honors clipboard ownership** · `crates/vault-macos/src/pasteboard.rs:130–132`

Vault supplies its original change count during timer expiry or lock. Cleanup leaves the test’s newly published copy in place.

```rust
if pb.changeCount() as i64 == cc {
            pb.clearContents();
        }
```

**Other locations cited by the checkpoint**

- `crates/vault-macos/tests/pasteboard.rs:32–36`
- `crates/vault-macos/src/pasteboard.rs:128–132`
- `crates/vault-app/src/clipboard.rs:74–79`

<a id="severity-low"></a>

## Low severity (15)

<a id="finding-14"></a>

### Finding 14. A slow save delays clipboard clearing and screen locking

**Low severity** · **High confidence** · Security-sensitive cleanup ordered after blocking I/O (CWE-696)  
Rule `vault.desktop.lock-save-order` · Source entries R01.14, R02.8, R03.12, R04.14

After a lock request on a dirty vault, a copied secret or previously revealed field can remain available while the application waits on storage. A clipboard reader or observer has a longer window to see content that should already be hidden.

**Root cause**

Desktop locking calls save before updating the primary window and scrubbing the pasteboard. On slow storage, the call can block before the UI or expiry timer can run.

**Assessment**

- Severity — The additional exposure window requires a dirty vault, slow persistence and a clipboard reader or observer during the delay. OS screen locking can independently obscure the display.
- Confidence — The desktop performs a dirty save synchronously before setting the locked flag, clearing owned clipboard contents and presenting the unlock screen. The save can wait for a cloud download and package lock.

**Validation limits**

- No elapsed time was measured. OS screen-lock behavior can independently constrain display exposure. No authentication bypass is claimed.

**Suggested fix**

Immediately obscure vault windows and clear owned clipboard contents when accepting a lock. Preserve unsaved state separately with a restricted background operation.

**Regression tests from the checkpoint**

- With persistence deliberately delayed by a test double, verify the clipboard clears and every vault view becomes inaccessible as soon as lock is requested.

#### Code evidence

**System lock request** · `crates/vault-app/src/autolock.rs:129–136`

Configured sleep, screen-lock and user-switch notifications enter the desktop lock handler.

```rust
let alive = weak.update(cx, |state, cx| match signal {
    // One setting covers all three triggers (05 §2.5 "lock on sleep/screen
    // lock"; user switch added under the same toggle).
    Signal::ScreenLocked | Signal::WillSleep | Signal::UserSwitched
        if state.settings.lock_on_sleep =>
    {
        state.lock(cx);
    }
```

**Lock synchronously saves a dirty vault** · `crates/vault-app/src/state.rs:1705–1708`

The lock handler waits for persistence before completing presentation and clipboard cleanup.

```rust
let saved = match self.vault.as_mut() {
    Some(vault) if vault.is_dirty() => Some(vault.save()),
    _ => None,
};
```

**Storage operations can block** · `crates/vault-sync/src/synced.rs:782–788`

Downloading an evicted primary and acquiring the package lock can both delay completion.

```rust
// Download an evicted primary BEFORE taking the lock: `ensure_downloaded` may block for
// up to 30 s, longer than another process waits for the lock. Inside, the re-check in
// `reconcile_primary` is then a no-op unless the file was evicted again meanwhile.
let _lock = if self.dirty {
    self.ensure_primary_downloaded()?;
    Some(PackageLock::exclusive(&self.path)?)
} else {
```

**Clipboard and primary view change afterward** · `crates/vault-app/src/state.rs:1736–1743`

The existing clipboard entry and rendered primary window are cleared after storage work.

```rust
self.clear_session();
self.clipboard_clear = None;
self.clipboard_deadline = None;
self.clipboard.clear_if_ours();
if self.screen == Screen::Main {
    self.screen = Screen::Unlock;
}
cx.notify();
```

#### Additional excerpts from contributing reviews

**Save waits for storage and the package lock** · `crates/vault-sync/src/synced.rs:785–791`

These operations can postpone return from the lock handler.

```rust
let _lock = if self.dirty {
    self.ensure_primary_downloaded()?;
    Some(PackageLock::exclusive(&self.path)?)
} else {
    None
};
self.save_with_lock_held()
```

Source entry R02.8.

**Clipboard and UI clear after saving** · `crates/vault-app/src/state.rs:1735–1743`

Sensitive presentation and clipboard cleanup occur after the potentially blocking work.

```rust
self.reset_security_forms();
self.clear_session();
self.clipboard_clear = None;
self.clipboard_deadline = None;
self.clipboard.clear_if_ours();
if self.screen == Screen::Main {
    self.screen = Screen::Unlock;
}
cx.notify();
```

Source entry R02.8.

**Storage waits** · `crates/vault-sync/src/synced.rs:782–787`

Save requests file download and acquires the package lock.

```rust
// Download an evicted primary BEFORE taking the lock: `ensure_downloaded` may block for
// up to 30 s, longer than another process waits for the lock. Inside, the re-check in
// `reconcile_primary` is then a no-op unless the file was evicted again meanwhile.
let _lock = if self.dirty {
    self.ensure_primary_downloaded()?;
    Some(PackageLock::exclusive(&self.path)?)
```

Source entry R03.12.

**Blocking download wait** · `crates/vault-macos/src/icloud.rs:95–105`

The macOS helper sleeps while waiting for the local copy.

```rust
imp::start_download(path)?;
let deadline = std::time::Instant::now() + timeout;
loop {
    if imp::status(path).is_some_and(imp::Status::is_local) {
        return Ok(());
    }
    let now = std::time::Instant::now();
    if now >= deadline {
        return Err(CloudError::Timeout);
    }
    std::thread::sleep(POLL_INTERVAL.min(deadline - now));
```

Source entry R03.12.

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state.rs:1705–1716`
- `crates/vault-app/src/state.rs:1726–1743`
- `crates/vault-sync/src/synced.rs:782–791`

<a id="finding-22"></a>

### Finding 22. A corrupt primary can block desktop recovery from intact local backups

**Low severity** · **High confidence** · Recovery workflow availability (CWE-693)  
Rule `unavailable-locked-vault-recovery` · Source entries R03.10

If a sync-folder writer corrupts the primary while the app is closed, the owner can be unable to unlock on a cold start. The desktop requires an unlocked vault before it even offers restore. The library has an authenticated replacement path for eligible same-ID vaults, but the desktop calls its keep-existing default.

**Assessment**

- Severity — The normal desktop recovery workflow can be taken offline. Local snapshots remain intact and manual recovery is possible.
- Confidence — Verified both desktop restore guards, the default library call and the cold-session initialization without a verified fallback. The working tree improves warm-session recovery but leaves this cold-start UI path unavailable.

**Validation limits**

- This is a loss of in-app availability, not destruction of the off-package backup.

**Suggested fix**

Expose a confirmed recovery flow on the locked screen, select a trusted local backup, authenticate it with the password and preserve the damaged primary separately.

**Suggested regression tests added for this handoff**

- Cold-start the desktop with a damaged synthetic primary and an authenticated local backup. From the locked screen, confirm recovery with the correct password. Assert the recovered contents match the fixture and the damaged original is preserved.
- Cancel recovery and repeat with an incorrect password. In both cases, verify the primary and backup remain byte-for-byte unchanged.

#### Code evidence

**Restore action** · `crates/vault-app/src/state/sync.rs:957–963`

The action refuses to proceed when locked.

```rust
pub fn request_restore(&mut self, backup: PathBuf, cx: &mut Context<Self>) {
    if self.refuse_while_replacing(cx) {
        return;
    }
    if self.locked || !self.listed_and_validated(&backup) {
        return;
    }
```

**Restore worker gate** · `crates/vault-app/src/state/sync.rs:1011–1014`

The second entry point also requires an unlocked session.

```rust
pub fn restore_backup(&mut self, password: SecretString, cx: &mut Context<Self>) {
    if self.busy.is_some() || self.locked {
        return;
    }
```

**Desktop library call** · `crates/vault-app/src/state/sync.rs:1028–1034`

The UI calls the default API.

```rust
self.run_bg_cx(
    Busy::Restoring,
    cx,
    move || {
        let result = vault.restore_from(&task_backup, &password);
        (vault, result)
    },
```

**Default mode** · `crates/vault-sync/src/synced.rs:1363–1368`

The API keeps a primary that cannot be unlocked.

```rust
pub fn restore_from(
    &mut self,
    backup: &Path,
    password: &SecretString,
) -> Result<RestoreOutcome, SyncError> {
    self.restore_from_with(backup, password, RestoreMode::KeepUnopenable)
```

**Authenticated replacement option** · `crates/vault-sync/src/synced/restore.rs:246–255`

The library can take an explicitly requested replacement path.

```rust
Err(SyncError::Vault(VaultError::WrongPassword))
| Err(SyncError::FileChangedSinceVerified(_)) => {
    if replace {
        tracing::warn!(
            "the given password does not open the vault file; replacing it with the backup as asked"
        );
        return Ok(RestorePath::Verbatim);
    }
    return Err(SyncError::Locked);
}
```

<a id="finding-25"></a>

### Finding 25. A legacy CLI save can authenticate previously unverified nonpassword slots

**Low severity** · **High confidence** · Insufficient validation of legacy credential metadata (CWE-345)  
Rule `unverified-legacy-key-slots` · Source entries R03.15

A writer to a never-stamped v1 or v2 vault can alter the unauthenticated list of known nonpassword key slots. If the owner unlocks it with their password and performs a normal legacy CLI save, the writer preserves and stamps that list. A full table blocks new enrollments in core, and a sufficiently large header stops previously written snapshots from being recognized on a later session.

**Assessment**

- Severity — The effect is confined to a narrow legacy path. Current-format creation and normal desktop password migration avoid it. The unverified slots do not grant the attacker the vault key.
- Confidence — Verified the working tree now removes unverified password slots before rewrapping them. Known nonpassword slots still pass both filters on a non-upgrading legacy save; serialize calls header_for_write, which stamps legacy headers. A password-based format upgrade drops nonpassword slots.

**Validation limits**

- No unauthorized unlock was established. Deferring a regular CLI save in favor of a trusted v4 upgrade avoids this legacy path.

**Suggested fix**

On first trusted migration or save of an unstamped legacy vault, preserve only independently verified slots and require re-enrollment for unverified factors. Align backup header recognition with the supported vault format.

**Suggested regression tests added for this handoff**

- Use legacy v1 and v2 fixtures containing verified and unverified nonpassword slots. After a password-authenticated migration or first CLI save, assert that only independently verified slots survive and that the owner can enroll a new factor.
- Reopen the migrated vault and its supported backup fixtures in a fresh session. Verify that core validation and backup discovery agree on which headers are supported.

#### Code evidence

**Unstamped legacy header** · `crates/vault-core/src/format.rs:1752–1757`

Legacy headers without a slot modification stamp have no digest.

```rust
pub fn digest(&self) -> Option<[u8; DIGEST_LEN]> {
    if self.format_version >= PLAINTEXT_BINDING_VERSION {
        return Some(Sha256::digest(self.to_bytes()).into());
    }
    let stamp = self.slots_modified_at?;
    let mut entries = vec![
```

**Known slots retained** · `crates/vault-core/src/vault.rs:1779–1783`

Known key slot kinds survive removal of unbound entries.

```rust
// The parser requires one slot (01 §2): never write a header without any.
let unstamped = self.header.slots_modified_at.is_none();
if unstamped && self.header.slots.iter().any(|s| s.as_key().is_some()) {
    self.header.slots.retain(|s| s.as_key().is_some());
}
```

**Password-only verification filter** · `crates/vault-core/src/vault.rs:1819–1821`

The KEK-based verification filter leaves nonpassword slots intact.

```rust
self.header
    .slots
    .retain(|s| !s.is_key_of(SlotKind::Password) || verified.contains(&s.id()));
```

**Enrollment limit** · `crates/vault-core/src/vault.rs:2029–2032`

Once the table is full, an enrollment request fails.

```rust
let kek = crypto::kek_from_bytes(kek)?;
if self.header.slots.len() >= format::MAX_SLOTS {
    return Err(format::too_many_slots());
}
```

**Backup recognition** · `crates/vault-sync/src/backup.rs:741–748`

The backup classifier rejects headers over its size threshold.

```rust
let version = u16::from_be_bytes([prefix[4], prefix[5]]);
let len = u32::from_be_bytes([prefix[6], prefix[7], prefix[8], prefix[9]]) as usize;
if !(MIN_FORMAT_VERSION..=FORMAT_VERSION).contains(&version) || len > MAX_HEADER_LEN {
    return false;
}
let mut header = vec![0u8; len];
file.read_exact(&mut header).is_ok()
    && Header::from_bytes(&header, version).is_ok_and(|h| h.vault_id == vault_id)
```

<a id="finding-27"></a>

### Finding 27. Periodic pinning can change a file’s access time outside the vault

**Low severity** · **High confidence** · Symlink following during metadata update (CWE-59)  
Rule `symlink-following-metadata-update` · Source entries R04.6

The macOS pin worker repeatedly updates the access time of a previously opened vault file by pathname. Replacing the primary entry with a symlink can redirect the update outside the package.

**Root cause**

The initial no-follow open is scoped to reading and parsing. The pin thread takes a separate pathname and uses it after the verified file handle has been released.

**Assessment**

- Severity — The update can affect access-time metadata on a file the app is permitted to timestamp. The operation preserves the modification time and file contents.
- Confidence — The pin thread retains the path and invokes the timestamp syscall without a no-follow flag.

**Suggested fix**

Anchor pin operations to a verified directory or file handle and prevent final symlink traversal. Stop pinning when the selected file identity changes.

**Regression tests from the checkpoint**

- Check that changing the primary to a symlink leaves the target's access time untouched.

#### Code evidence

**Pin enrollment** · `crates/vault-sync/src/synced.rs:369–371`

A successfully parsed primary path is registered with the cloud hook.

```rust
let last_written = Some(fingerprint(Some(&meta), &bytes));
let locked = LockedVault::parse(&bytes)?;
hooks.pin(&file);
```

**Retained pathname** · `crates/vault-macos/src/icloud.rs:125–129`

The background worker uses the same path again after each interval.

```rust
.spawn(move || {
    loop {
        touch_atime(&owned);
        match rx.recv_timeout(PIN_INTERVAL) {
            Err(RecvTimeoutError::Timeout) => continue,
```

**Following timestamp update** · `crates/vault-macos/src/icloud.rs:184–186`

The syscall resolves the final entry as it exists at the time of each update.

```rust
// SAFETY: `cpath` is a valid NUL-terminated string and `times` is a
// two-element timespec array, both alive for the duration of the call.
let rc = unsafe { libc::utimensat(libc::AT_FDCWD, cpath.as_ptr(), times.as_ptr(), 0) };
```

**Other locations cited by the checkpoint**

- `crates/vault-macos/src/icloud.rs:121–129`
- `crates/vault-macos/src/icloud.rs:174–186`

<a id="finding-28"></a>

### Finding 28. Valid legacy CLI vaults can accumulate snapshots outside retention

**Low severity** · **High confidence** · Inconsistent input limits in backup retention (CWE-400)  
Rule `inconsistent-backup-header-limit` · Source entries R04.11

The core reader accepts headers larger than the backup validator's 16 KiB limit. With an affected legacy vault, successive CLI sessions can create full snapshots that later sessions omit from the hourly check and retention.

**Root cause**

A legacy header can contain many known non-password slots. The CLI keeps that format during ordinary saves. A freshly written snapshot is temporarily trusted in memory, but a new session uses the stricter backup header cap and excludes the same snapshot.

**Assessment**

- Severity — This requires a previously unstamped legacy vault, a storage writer, enabled local backups, and repeated saves. The direct effect is cumulative local disk use.
- Confidence — Verified the distinct header limits, retained non-password slot types, session-local cache, and inclusion predicates in snapshot scheduling and retention.

**Suggested fix**

Use a shared header definition and accepted limits for primary files and backup validation. Bound validation cost with separate read and scheduling budgets.

**Regression tests from the checkpoint**

- Check that a valid core header larger than 16 KiB remains eligible for hourly scheduling and retention after restarting the client.

#### Code evidence

**Legacy slot handling** · `crates/vault-core/src/vault.rs:1819–1821`

Recognized non-password slots survive the legacy password-slot filter and contribute to the serialized header.

```rust
self.header
    .slots
    .retain(|s| !s.is_key_of(SlotKind::Password) || verified.contains(&s.id()));
```

**Backup header gate** · `crates/vault-sync/src/backup.rs:741–745`

The backup reader refuses a header over its smaller, local cap, even when the core format permits it.

```rust
let version = u16::from_be_bytes([prefix[4], prefix[5]]);
let len = u32::from_be_bytes([prefix[6], prefix[7], prefix[8], prefix[9]]) as usize;
if !(MIN_FORMAT_VERSION..=FORMAT_VERSION).contains(&version) || len > MAX_HEADER_LEN {
    return false;
}
```

**Snapshot scheduling** · `crates/vault-sync/src/backup.rs:799–802`

An existing snapshot must pass this validator to satisfy a fresh session's hourly check.

```rust
.filter(|b| b.kind == BackupKind::Snapshot && b.taken_at <= now)
.take(NEWEST_PROBES)
.find(|b| expect.admits(b))
.map(|b| b.taken_at),
```

**Rotation eligibility** · `crates/vault-sync/src/backup.rs:951–954`

Only validated snapshots can be selected for ordinary pruning.

```rust
let mut snaps: Vec<&BackupInfo> = infos
    .iter()
    .filter(|i| i.kind == BackupKind::Snapshot && i.validated)
    .collect();
```

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/backup.rs:54–56`
- `crates/vault-sync/src/backup.rs:741–748`
- `crates/vault-sync/src/backup.rs:793–808`
- `crates/vault-sync/src/backup.rs:951–955`
- `crates/vault-core/src/vault.rs:1815–1821`
- `crates/vault-core/src/format.rs:705–723`

<a id="finding-37"></a>

### Finding 37. A wide legacy item can delay opening a supplied vault

**Low severity** · **High confidence** · Excessive algorithmic complexity (CWE-407)  
Rule `quadratic-legacy-field-migration` · Source entries R07.7

Opening a valid version 1 vault can spend disproportionate CPU time assigning field identifiers to an item. Every field without an identifier causes the decoder to revisit all preceding fields.

**Root cause**

The legacy format allows omitted field IDs. Migration obtains each field's ordinal by counting matching names in the entire prior prefix. Many missing IDs in one item make the number of comparisons grow quadratically, even though each field only needs one count update.

**Assessment**

- Severity — The owner must explicitly choose and unlock a valid legacy vault from another party. The slowdown affects that operation and the desktop runs it in a background job.
- Confidence — The nested field comparisons are explicit in the decoder. Both the accepted version and background unlock path were verified. Wall-clock impact was not measured.

**Validation limits**

- Authentication and the outer file-size limit still apply. The verified effect is local to opening the supplied vault. No timing measurements were made.

**Suggested fix**

Maintain one running occurrence count per field name while decoding. Increment it for fields with explicit IDs too so historical derived IDs stay stable.

**Regression tests from the checkpoint**

- Check that mixed explicit and absent legacy IDs yield the previous identifiers while name counting performs one update per field.

#### Code evidence

**Legacy ID representation** · `crates/vault-core/src/format.rs:2269–2275`

An absent ID is allowed for version 1 after the parser rejects it on newer-format records.

```rust
let id = match m.take("id") {
    Some(v) => Some(as_uuid(v, "field.id")?),
    None if format_version >= 2 => {
        return Err(malformed("field: missing key \"id\" (format version 2)"));
    }
    None => None,
};
```

**Authenticated item conversion** · `crates/vault-core/src/format.rs:2500`

The decoded item sends its full field array to the migration code.

```rust
let fields = fields_from_value(m.required("fields")?, id, format_version)?;
```

**Repeated prefix count** · `crates/vault-core/src/format.rs:2319–2327`

Each missing ID scans all previous decoded fields to derive one ordinal.

```rust
for (i, (mut field, explicit)) in decoded.into_iter().enumerate() {
    if !explicit {
        let ordinal = fields[..i]
            .iter()
            .filter(|earlier: &&Field| earlier.name == field.name)
            .count();
        field.id = Field::derived_id(item_id, &field.name, ordinal);
    }
    fields.push(field);
```

**Desktop unlock job** · `crates/vault-app/src/state.rs:1368–1373`

The worker waits for the full vault unlock to finish, limiting the direct impact to that job.

```rust
self.run_bg_timed(
    Busy::Unlocking,
    cx,
    move || {
        let result = vault.unlock(&password);
        // I-02: the file as opened, before the cleanup or upgrade below rewrite it.
```

**Other locations cited by the checkpoint**

- `crates/vault-core/src/format.rs:2319–2325`

<a id="finding-48"></a>

### Finding 48. Viewing an imported one-time-code field repeatedly consumes foreground processing time

**Low severity** · **High confidence** · Desktop resource consumption (CWE-400)  
Rule `desktop-totp-setup-render-budget` · Source entries R11.2

A person supplying a CSV can include a single large one-time-code setup value. While its item is visible, the desktop repeatedly parses the entire value on the UI thread, including after validation has already failed. This creates recurring CPU and memory-allocation pressure.

**Root cause**

The CSV loader accepts a TOTP cell under the aggregate import budget. While the item is visible, the ticker requests repeated redraws based on the field kind. Rendering invokes the URI and base32 parser and rebuilds intermediate data each time.

**Assessment**

- Severity — The work recurs during ordinary viewing, but the input is bounded and changing the selection stops it.
- Confidence — The once-per-second trigger, size accounting and repeated parse are explicit in source. The UI delay on a particular Mac was not measured.

**Validation limits**

- Input is bounded by the import size limit. Leaving the item stops its main-detail timer work.
- No hardware-specific timing, UI lockout, or credential disclosure was established.

**Suggested fix**

Set practical bounds for setup URIs and decoded keys before allocating, and cache both successful and unsuccessful parsing by field revision. Clear cached key material on lock.

**Regression tests from the checkpoint**

- Verify that rendering an unchanged invalid TOTP field on multiple clock ticks performs at most one setup parse.
- Verify that an oversized setup is rejected before allocating in proportion to its size.

#### Code evidence

**CSV keeps one-time-code values verbatim** · `crates/vault-core/src/import.rs:574–584`

The CSV handler retains a TOTP value subject to generic importer accounting.

```rust
for (name, kind, col) in &parts {
    let cell = col.and_then(|c| rec.get(c)).unwrap_or("");
    let value = if crate::export::is_secret_kind(*kind) {
        cell
    } else {
        strip_formula_guard(cell)
    };
    if !value.is_empty() {
        let kind = mask_secret(*kind, name, value);
        budget.charge_field(name, value, None, item.fields.len())?;
        item.fields.push(Field::new(
```

**The selected item schedules repeated rendering** · `crates/vault-app/src/screens/main.rs:350–357`

A visible item with a TOTP field requests another render every second.

```rust
loop {
    let to_next_second = 1000 - text::now_millis() % 1000;
    cx.background_executor()
        .timer(Duration::from_millis(to_next_second + 5))
        .await;
    let alive = this.update(cx, |this, cx| {
        if detail::shows_totp(this.state.read(cx)) {
            cx.notify();
```

**Each field render parses its full setup again** · `crates/vault-app/src/screens/main/detail.rs:1089–1094`

The error branch returns a label for this render and retains no validation result for the next one.

```rust
fn render_totp(&self, ix: usize, field: &Field, now_ms: u64, cx: &App) -> AnyElement {
    let theme = cx.theme();
    let Some(totp) = parse_totp(&field.value) else {
        return ui::muted("Invalid one-time code setup", cx)
            .debug_selector(|| "totp-invalid".into())
            .into_any_element();
```

**The parser allocates from the field length** · `crates/vault-core/src/totp.rs:62–72`

Base32 normalization sizes an allocation from the full supplied value, processes its characters and invokes the decoder.

```rust
fn decode_secret(raw: &[u8]) -> Result<Zeroizing<Vec<u8>>, TotpError> {
    let text = std::str::from_utf8(raw).map_err(|_| TotpError::InvalidSecret)?;
    let mut cleaned: Zeroizing<String> = Zeroizing::new(String::with_capacity(text.len()));
    cleaned.extend(
        text.chars()
            .filter(|c| !c.is_whitespace() && *c != '-' && *c != '=')
            .map(|c| c.to_ascii_uppercase()),
    );
    // Moved (not cloned) into `Secret`, which zeroizes on drop via totp-rs's `zeroize` feature.
    let encoded = Secret::Encoded(std::mem::take(&mut *cleaned));
    let bytes = Zeroizing::new(encoded.to_bytes().map_err(|_| TotpError::InvalidSecret)?);
```

<a id="finding-51"></a>

### Finding 51. Previewing a small PNG attachment can allocate hundreds of megabytes for unused metadata

**Low severity** · **High confidence** · Desktop resource consumption (CWE-409)  
Rule `attachment-preview-png-metadata-budget` · Source entries R11.5

A PNG from an external source can meet the attachment preview’s file-size and pixel limits while expanding an embedded color profile to hundreds of megabytes. The allocation happens when the user previews the attachment, even for an image with few pixels.

**Root cause**

The app selects a preview by file size and extension. It checks PNG pixel dimensions and sends the original stream to the toolkit. The pinned PNG decoder expands the color profile under its own allocation limit. The icon path strips these chunks first.

**Assessment**

- Severity — File selection and preview are required, and the decoder's finite memory limit bounds this local effect.
- Confidence — The app passes the original PNG to its pinned decoder. That decoder inflates embedded color profiles under a 512 MiB default budget independently of the visible image dimensions.

**Validation limits**

- Attachment preview is user-initiated, runs in a background worker, and normally admits one read at a time. The decoder applies a finite budget.
- Peak memory, delays or process termination were not measured. File authentication protects stored bytes and cannot establish the safety of a file the user originally attached.

**Suggested fix**

Apply the existing PNG metadata-stripping helper before attachment preview, and give the preview decoder an explicit allocation budget for the pixels and metadata it actually needs.

**Regression tests from the checkpoint**

- Exercise the preview handler with a small PNG carrying a large compressed profile and verify the metadata is stripped before decoder construction.

#### Code evidence

**Preview accepts a user-selected attachment** · `crates/vault-app/src/state/attachments.rs:591–597`

The selected attachment's file name and declared size decide which preview decoder will receive the bytes.

```rust
let Some(kind) = self
    .shown_attachment(id)
    .and_then(|(name, size)| preview_kind(&name, size))
else {
    return;
};
self.start_read(id, ReadPurpose::Preview(kind), cx);
```

**PNG sizing covers image dimensions** · `crates/vault-app/src/state/attachments.rs:1047–1051`

The PNG check counts pixels from the image header. Compressed metadata size does not contribute to this budget.

```rust
match format {
    gpui::ImageFormat::Png => {
        (b.get(12..16)? == b"IHDR").then_some(())?;
        Some(be32(16)? * be32(20)?)
    }
```

**The preview decoder receives the original bytes** · `crates/vault-app/src/state/attachments.rs:986–992`

The toolkit decodes the original stream, including the embedded profile.

```rust
if !image_fits(format, &bytes) {
    return ReadResult::Unavailable("No preview: this image is too large.");
}
// gpui takes ownership of the encoded bytes; they are freed, not wiped.
let image = gpui::Image::from_bytes(format, bytes.to_vec());
match image.to_image_data(svg) {
    Ok(render) => ReadResult::Image(render),
```

**Icon processing already strips unnecessary metadata** · `crates/vault-app/src/icon_image.rs:104–110`

The sibling code has a reusable control that removes compressed metadata ahead of the decoder.

```rust
/// PNG chunks dropped before decoding: compressed or free-form metadata.
const DROPPED_CHUNKS: [&[u8; 4]; 5] = [b"iCCP", b"tEXt", b"zTXt", b"iTXt", b"eXIf"];

/// `bytes` without the [`DROPPED_CHUNKS`] when it is a PNG (other chunks are copied
/// verbatim, CRCs included); JPEG and anything else unchanged. A PNG whose chunk lengths
/// run past the end is refused.
pub fn strip_png_metadata(bytes: &[u8]) -> Result<std::borrow::Cow<'_, [u8]>, Refusal> {
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/attachments.rs:986–991`

<a id="finding-52"></a>

### Finding 52. Upgrading or rotating another vault can delete this Mac’s Touch ID enrollment

**Low severity** · **High confidence** · Missing ownership check for biometric enrollment deletion (CWE-863)  
Rule `keychain-enrollment-ownership` · Source entries R12.1

If the app loses a vault’s Touch ID policy while its Keychain enrollment survives, a successful format upgrade or key rotation in another package with the same public vault ID can delete the genuine enrollment. Restoring settings alone can no longer recover it.

**Root cause**

The app treats a missing policy as permission to clean up an enrollment. Both package-maintenance paths pass the public vault ID to the native implementation, whose deletion queries identify the records by that ID. A successful unlock proves authority over the opened package only.

**Assessment**

- Severity — The extra harm is permanent removal of the local biometric enrollment. The real vault remains accessible by master password, and the owner can enroll again. The local policy must already be missing.
- Confidence — Both shipping callers and the native deletion queries use the public ID in the missing-policy case. Hardware behavior was assessed from the source.

**Validation limits**

- Requires an existing enrollment on a Mac where the signed app can manage its Keychain records. No live enrollment was exercised.

**Suggested fix**

Require positive evidence that the unlocked key owns the native enrollment before removing it. Preserve an unclaimed enrollment for explicit recovery by its owner.

**Regression tests from the checkpoint**

- Keep the original Keychain records across upgrade and rotation of a different-key, same-ID package when the Touch ID policy entry is absent.

#### Code evidence

**Read the optional enrollment record** · `crates/vault-app/src/state/touch_id.rs:335–342`

The unlocked package's public ID selects local policy. Missing or discarded settings leave this lookup empty.

```rust
pub(super) fn touch_check(&self) -> TouchCheck {
    let policy = self
        .vault_id
        .and_then(|id| self.settings.touch_id.get(&id))
        .map(|t| PolicyCheck {
            slot: t.slot_id,
            tag: t.tag,
            stale: t.stale || !self.touch.enrolled || self.touch.biometry_changed,
```

**Authorize cleanup with no owner record** · `crates/vault-app/src/state/touch_id.rs:210–214`

The empty-policy branch grants permission to delete the native enrollment without matching the unlocked key to an owner.

```rust
/// Whether the unlocked vault (`session`) may remove this vault id's Keychain item:
/// no Touch ID entry is stored, or it is not another file's.
pub(super) fn may_unenroll(&self, session: Option<LocalSession>) -> bool {
    self.policy.is_none() || self.claim(session).is_some_and(|c| c != Claim::Foreign)
}
```

**Invoke cleanup during a legacy upgrade** · `crates/vault-app/src/state.rs:1386–1392`

A successful password unlock triggers the format upgrade, carrying permission from the optional policy.

```rust
// A file below the current format moves to it now: it needs the password
// (only a password unlock has it; a Touch ID unlock never upgrades).
let upgraded = match result {
    Ok(()) => {
        let unenroll = check.may_unenroll(session);
        upgrade_format(&mut vault, &password, &*bio, unenroll, device_id, hooks)
    }
```

**Pass the upgraded file’s public ID** · `crates/vault-app/src/state.rs:2059–2067`

A successful save triggers native cleanup using the file's vault ID.

```rust
    .and_then(|()| vault.save().map_err(|e| e.to_string()));
let done = |bio: &dyn Biometrics| {
    if unenroll && let Err(e) = bio.unenroll(vault_id) {
        eprintln!("vault: could not remove the Touch ID Keychain item: {e}");
    }
    Some(Upgrade::Done)
};
let error = match result {
    Ok(()) => return done(bio),
```

**Decide cleanup for key rotation** · `crates/vault-app/src/state/rotation.rs:321–324`

The rotation path checks whether the Touch ID entry is foreign. An absent entry passes this check too.

```rust
// L-39: the session the rotation starts from (its entries move to the new tag), and
// whether this vault id's Keychain item is ours to remove (not another file's).
let (start, unenroll) = (self.local, !self.touch_foreign());
let Some(mut vault) = self.take_vault() else {
```

**Remove the native enrollment after rotation** · `crates/vault-app/src/state/rotation.rs:388–394`

A successful rotation invokes the same UUID-based cleanup.

```rust
// Core dropped every enclave slot; this Mac's Keychain item goes
// with it.
if matches!(result, Ok(RotateOutcome::Rotated { .. }))
    && unenroll
    && let Err(e) = bio.unenroll(vault_id)
{
    eprintln!("vault: could not remove the Touch ID Keychain item: {e}");
```

**Delete both Keychain records** · `crates/vault-macos/src/biometric.rs:355–359`

Both the wrapped key and the Secure Enclave key reference are selected using names derived from the supplied UUID (lines 306–317).

```rust
pub(super) fn unenroll(vault_id: Uuid) -> Result<(), MacError> {
    let (service, account, tag) = strings(vault_id);
    let item = delete(&item_query(&service, &account));
    let key = delete(&key_query(&tag));
    item.and(key)
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/touch_id.rs:212–214`
- `crates/vault-app/src/state.rs:1390–1391`
- `crates/vault-app/src/state/rotation.rs:323`

<a id="finding-54"></a>

### Finding 54. An open attachment save dialog can show its filename after Vault locks

**Low severity** · **High confidence** · Sensitive metadata left visible after session lock (CWE-200)  
Rule `sensitive-data-in-locked-ui` · Source entries R13.1

Saving a decrypted attachment places its filename in a native dialog. If Vault locks while the dialog is open, a person who can see that desktop can still see the name. The lock guard prevents a late dialog result from writing the file.

**Root cause**

The native attachment save dialog receives decrypted metadata and stays outside the open-panel registry that Vault cancels during lock.

**Assessment**

- Severity — Exposure is limited to the suggested filename in one already-open save dialog. It requires visibility of the user's desktop.
- Confidence — The filename, dialog API, separate cancellation handle and stale-result guard are directly visible in source. Native rendering was not exercised.

**Validation limits**

- Visibility depends on the panel still being open and the desktop being viewable. An OS login screen can conceal the whole desktop.

**Suggested fix**

Track and dismiss the attachment save panel when the lock generation changes. A neutral suggested filename also prevents disclosure until cancellation is available.

**Regression tests from the checkpoint**

- Keep an attachment save dialog open during an application lock and verify that the sensitive filename disappears and no file is written.

#### Code evidence

**Stored attachment filename** · `crates/vault-app/src/state/attachments.rs:700–706`

The shown item supplies its decrypted attachment name.

```rust
fn shown_attachment(&self, id: Uuid) -> Option<(String, u64)> {
    let item = self.shown_item()?;
    let a = item.attachments.iter().find(|a| a.id == id)?;
    if self.is_hidden_attachment(item, a) {
        return None;
    }
    Some((a.name.clone(), a.size))
```

**Suggested save name** · `crates/vault-app/src/state/attachments.rs:623–626`

The session generation is recorded, but the name is handed to the native picker immediately.

```rust
let (lock_gen, epoch) = (self.lock_gen, self.epoch);
let pick = crate::ui::pick_new_path(&dir, &name, cx);
cx.spawn(async move |this, cx| {
    let Some(path) = pick.await else {
```

**Native save dialog** · `crates/vault-app/src/ui.rs:616–621`

This API exposes a result receiver and passes the name to the native prompt.

```rust
/// Shows the native save panel in `dir` with `name` suggested; resolves to the chosen
/// path, or `None` if cancelled.
pub fn pick_new_path(dir: &Path, name: &str, cx: &App) -> Task<Option<PathBuf>> {
    let rx = cx.prompt_for_new_path(dir, Some(name));
    cx.background_executor().spawn(async move {
        match rx.await {
```

**Lock cancellation** · `crates/vault-app/src/state.rs:1683–1687`

The lock path invokes the icon chooser's cancellation handler. Its implementation tracks a different open panel.

```rust
self.lock_gen = self.lock_gen.wrapping_add(1);
// A file panel opened in this session closes with it (M-04). Its callback only
// spawns, and the result is dropped by the `lock_gen` check.
(self.icon_images.cancel_chooser)();
self.abandon_qr_scan();
```

**Native cancellation owner** · `crates/vault-macos/src/panel.rs:183–192`

Only the open panel stored in CURRENT is cancelled. The GPUI save dialog was created outside that registry.

```rust
// Cloned out first: the completion handler (maybe run inside
// `cancel:`) takes the slot itself.
let panel = CURRENT.with(|c| c.borrow().clone());
if let Some(panel) = panel {
    // SAFETY: `cancel:` is the panel's Cancel button action and takes
    // any sender, nil included. We are on the main thread (checked
    // above) and hold a retained reference to the panel, so it stays
    // alive through the call even when its completion handler runs
    // inside it and clears `CURRENT`.
    unsafe { panel.cancel(None) };
```

**Late result guard** · `crates/vault-app/src/state/attachments.rs:645–652`

The generation check runs after the save dialog returns and prevents an unauthorized write.

```rust
/// The save panel returned `request.path`: ask before writing plaintext.
fn save_path_chosen(&mut self, request: SaveRequest, cx: &mut Context<Self>) {
    if self.lock_gen != request.lock_gen
        || self.epoch != request.epoch
        || self.selection != Some(request.item)
        || self.locked
    {
        return;
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/attachments.rs:623–625`

<a id="finding-59"></a>

### Finding 59. CLI attachment retrieval exposes incomplete output before verification finishes

**Low severity** · **High confidence** · Publication before complete integrity verification (CWE-354)  
Rule `premature-publication` · Source entries R14.1

A process watching the requested output path can consume part of an attachment that the CLI ultimately rejects. Removing the file on failure cannot recall bytes a consumer has already read.

**Root cause**

The attachment reader can return authenticated chunks before reporting a failure in a later chunk or in its final length check. The CLI writes these chunks directly to the requested filename. Once another process has opened or copied that file, unlinking it cannot revoke the handle or discard the copy.

**Assessment**

- Severity — The effect is limited to the integrity of one retrieved attachment in a workflow that consumes output before the CLI exits. Each delivered chunk has passed its own authentication check.
- Confidence — The CLI and streaming reader establish the order of file creation, chunk delivery, final authentication and cleanup. The review did not observe a downstream consumer.

**Validation limits**

- No runtime timing, downstream automation or additional disclosure was observed.

**Suggested fix**

Write to an exclusively created owner-only staging file. After a successful end of stream and fsync, publish it atomically at the requested path with no-replace semantics. Remove the staging file on failure.

**Regression tests from the checkpoint**

- Check that the requested output path stays absent until successful verification, including when a reader reports an error after yielding data.
- Check that a destination created concurrently is preserved.

#### Code evidence

**Attachment retrieval** · `crates/vault-cli/src/main.rs:857–858`

The CLI passes the streaming reader to the output writer.

```rust
let mut reader = sv.open_attachment(item, id).map_err(sync_err)?;
write_new_private(out, &mut reader)
```

**Chunk verification and final length** · `crates/vault-core/src/attachment.rs:275–282`

The decryptor emits each verified chunk before evaluating the complete output length.

```rust
    let aad = attachment_chunk_aad(ATTACHMENT_VERSION, vault_id, r.id, i, n);
    let nonce: &[u8; NONCE_LEN] = &r.chunk_nonces[i as usize];
    let pt = crypto::open(&r.key, nonce, &aad, &buf[..got]).ok_or(AttachmentError::Tampered)?;
    total += pt.len() as u64;
    out.write_all(&pt)?;
}
if total != r.size {
    return Err(AttachmentError::Tampered);
```

**End-of-stream integrity result** · `crates/vault-sync/src/attachments.rs:831–841`

The reader delivers chunks separately from the terminal result, which can still signal an integrity error.

```rust
match self.rx.recv() {
    Ok(Msg::Chunk(chunk)) => {
        // The previous chunk is wiped as it is dropped here.
        self.buf = chunk;
        self.pos = 0;
    }
    Ok(Msg::End(result)) => {
        self.end = Some(result.map_err(|e| match e {
            AttachmentError::Tampered => Failure::Tampered,
            AttachmentError::Io(e) => Failure::Io(e.kind()),
            _ => Failure::InvalidRef,
```

**Creation of the final output file** · `crates/vault-cli/src/main.rs:864–873`

The CLI creates the requested name and copies into it while verification is in progress. Cleanup occurs after the copy has returned an error.

```rust
fn write_new_private(out: &Path, reader: &mut impl std::io::Read) -> Result<()> {
    let mut f = create_private(out)?;
    let result = std::io::copy(reader, &mut f)
        .map(drop)
        .and_then(|()| f.sync_all())
        .with_context(|| format!("writing {}", out.display()));
    if result.is_err() {
        drop(f);
        let _ = fs::remove_file(out);
    }
```

**Other locations cited by the checkpoint**

- `crates/vault-cli/src/main.rs:865–872`

<a id="finding-65"></a>

### Finding 65. A changed image path can prevent further QR imports before image decoding begins

**Low severity** · **High confidence** · Availability (CWE-367)  
Rule `blocking-qr-file-preflight` · Source entries R17.4

The desktop QR preflight can block while opening a file that changed after selection. The scan deadline restores the UI, but the background task continues to occupy the only scanner.

**Root cause**

Preflight checks the file type by path before a blocking open. If the file changes between those operations, open can wait before descriptor validation executes. The worker holds the one active decode guard throughout preflight. The timer only updates the UI, so later scans continue to see the guard.

**Assessment**

- Severity — The additional harm is limited to QR import in the running process. It requires a concurrent change in a writable location selected by the user. Other vault functions remain available.
- Confidence — The opening order, the single-scan guard and the independent timer are visible in source. The native implementation documents the same blocking-open semantics. The race was not timed on a device.

**Validation limits**

- Requires concurrent control of the chosen file's directory. The operation recovers if the open returns or the user restarts Vault.

**Suggested fix**

Use a nonblocking, no-follow open and validate the resulting descriptor before reading. Reuse that descriptor or a bounded buffer for the remaining checks and decode.

**Regression tests from the checkpoint**

- Verify that replacing a selected regular file with a nonregular input cannot leave QR import occupied.

#### Code evidence

**Worker owns the scan guard** · `crates/vault-app/src/state/qr.rs:254–255`

The guard is acquired before the preflight starts.

```rust
let scanner = self.qr.clone();
let decoding = DecodeGuard::start(self.qr_decoding.clone());
```

**Preflight opens the pathname** · `crates/vault-app/src/state/qr.rs:107–112`

The regular-file check and descriptor validation are separated by a blocking open.

```rust
if !std::fs::symlink_metadata(path)?.file_type().is_file() {
    return Ok(ImageCheck::NotImage);
}
let mut file = std::fs::File::open(path)?;
if !file.metadata()?.is_file() {
    return Ok(ImageCheck::NotImage);
```

**Later scans check worker state** · `crates/vault-app/src/state/qr.rs:229–234`

A blocked worker keeps the only scanner occupied.

```rust
fn decode_still_running(&mut self, cx: &mut Context<Self>) -> bool {
    let running = self.qr_decoding.load(Ordering::Acquire);
    if running {
        self.show_toast(STILL_SCANNING, cx);
    }
    running
```

**Nonblocking native read** · `crates/vault-macos/src/qr.rs:301–308`

The subsequent native reader already avoids blocking during open, but the earlier desktop preflight must complete first.

```rust
let file = std::fs::OpenOptions::new()
    .read(true)
    .custom_flags(libc::O_NONBLOCK)
    .open(path)
    .map_err(read_error)?;
let meta = file.metadata().map_err(read_error)?;
if !meta.is_file() {
    return Err(read_error("not a regular file"));
```

**Other locations cited by the checkpoint**

- `crates/vault-app/src/state/qr.rs:255–265`

<a id="finding-74"></a>

### Finding 74. Adding an attachment in the CLI can hang or save a different file

**Low severity** · **High confidence** · File identity changes between validation and use (CWE-367)  
Rule `filesystem-check-use-race` · Source entries R24.1

The CLI checks the source pathname before unlocking the vault, then opens that pathname again to read the attachment. Another user who can replace entries in the source directory can stall the command or cause it to save different, same-length content under the selected name.

**Root cause**

The metadata check establishes type and size for the first lookup. After unlocking the vault, the CLI resolves the path again in a blocking open. Attachment sealing consumes that new handle and validates the byte count against the earlier size. A change of directory entry between lookups can therefore change which object supplies the bytes or prevent the command from reaching sealing.

**Assessment**

- Severity — The effect is confined to one user-invoked attachment operation. It requires the ability to replace entries in the selected directory during the operation. The command can be interrupted, and an incorrect attachment can be removed. The reviewed path establishes no access to the rest of the vault.
- Confidence — The CLI uses separate pathname lookups with vault unlocking in between. The storage layer accepts the later reader and checks its byte length. Source review confirms the control gap; no timing experiment was performed.

**Validation limits**

- No race was exercised and the permissions of any deployed source directory were not inspected.

**Suggested fix**

Open the source once with nonblocking semantics before unlocking the vault. Check the type and size on that descriptor, restore ordinary blocking behavior for a verified regular file, and stream from the same descriptor into attachment sealing. Preserve the existing size and end-of-stream checks.

**Regression tests from the checkpoint**

- Verify that an opened regular file remains the attachment source when its directory entry is subsequently replaced.
- Verify that a nonregular source is refused promptly and that oversized regular files are still refused.

#### Code evidence

**CLI checks attachment type and length** · `crates/vault-cli/src/main.rs:882–888`

The CLI checks what the pathname currently resolves to and retains its metadata for the subsequent operation.

```rust
let meta = fs::metadata(src).with_context(|| format!("reading {}", src.display()))?;
if !meta.is_file() {
    bail!("{} is not a regular file", src.display());
}
if meta.len() > MAX_ATTACHMENT_SIZE {
    bail!("file is larger than 100 MB");
}
```

**A second lookup supplies the attachment stream** · `crates/vault-cli/src/main.rs:894–900`

The intervening vault unlock and item lookup separate the check from the blocking open. The CLI pairs the new descriptor with the earlier length and saves the attachment on success.

```rust
let mut sv = open_synced(&path, &pw)?;
let item = synced_item(&sv, item)?;
let file = fs::File::open(src).with_context(|| format!("opening {}", src.display()))?;
let id = sv
    .add_attachment(item, &name, file, meta.len(), now_millis())
    .map_err(sync_err)?;
save_and_warn(&mut sv)?;
```

**The sync layer accepts the CLI’s reader** · `crates/vault-sync/src/synced/attachments.rs:59–65`

The sync library encrypts bytes from the supplied stream. It receives no file identity from the prior path check.

```rust
// `seal` consumes the reference and hands it back only on success (one ref, one seal).
let mut sealed = None;
write_atomic_stream(&blob, Mode::Replace, |file, _tmp| {
    let (r, _len) = attachment::seal(vault_id, r, data, file)?;
    sealed = Some(r);
    Ok(())
})?;
```

**Sealing enforces the declared length** · `crates/vault-core/src/attachment.rs:212–220`

A short stream is rejected. The rest of the function also rejects extra data at lines 228–233. These guards run after the open and accept exactly sized streams regardless of file identity.

```rust
for i in 0..n {
    let want = plain_len(r.size, i, n);
    let got = read_full(&mut plain, &mut buf[..want])?;
    consumed += got as u64;
    if got < want {
        return Err(AttachmentError::SizeMismatch {
            expected: r.size,
            actual: consumed,
        });
```

**Existing read helper checks the descriptor** · `crates/vault-sync/src/synced.rs:1794–1804`

The general input helper demonstrates the repository's nonblocking open and descriptor-based regular-file check. The same opening rule can be used without buffering attachment plaintext.

```rust
let mut file = fs::OpenOptions::new()
    .read(true)
    .custom_flags(OFlags::NONBLOCK.bits() as i32)
    .open(path)?;
let meta = file.metadata()?;
if !meta.is_file() {
    return Err(std::io::Error::new(
        ErrorKind::InvalidInput,
        "not a regular file",
    ));
}
```

**Other locations cited by the checkpoint**

- `crates/vault-cli/src/main.rs:896–898`
- `crates/vault-sync/src/synced/attachments.rs:61–64`

<a id="finding-76"></a>

### Finding 76. A backup item’s title can remain visible after Vault locks

**Low severity** · **High confidence** · Exposure of sensitive metadata on the lock screen (CWE-359)  
Rule `sensitive-information-in-lock-screen-notification` · Source entries R26.1

Copying a backup item while an unlocked-session warning is visible can add the item’s title to that warning. If Vault locks before the warning expires and the lock succeeds, someone viewing the unlock screen can read the title.

**Root cause**

The backup viewer uses the decrypted item title for copy feedback. The shared notification code flattens that feedback into an existing warning. Lock preserves the entire warning string, and the root view renders that string on the unlock screen.

**Assessment**

- Severity — The exposure is limited to item metadata during an overlapping warning. A person still needs a view of the app’s unlock screen. The copy notification contains the item title only.
- Confidence — The copy, message composition, lock handling and rendering all appear in the current desktop source. The timing window was checked statically.

**Validation limits**

- Requires an active, unexpired warning and a visible app unlock screen. A subsequent warning can replace the combined message. With an open main window the configured warning lifetime is ten seconds. No runtime reproduction was performed.

**Suggested fix**

Keep lock-safe warning text separate from session-only notification details. On lock, discard the details and render only the warning text approved for the locked screen.

**Regression tests from the checkpoint**

- While a warning is visible, copy a backup item with a distinctive title and lock. Verify the warning remains and the title is absent from the unlock screen.

#### Code evidence

**The backup copy notification includes the item title** · `crates/vault-app/src/state/viewer.rs:97–106`

The selected backup item supplies the title that the successful copy sends to the main window.

```rust
let title = copy.title.clone();
let result = self.vault.as_mut()?.edit(|v| Ok(v.insert(copy, now)));
match edit_result(result) {
    Ok(id) => {
        self.vault_changed();
        self.schedule_autosave(cx);
        self.show_toast(
            format!("Copied \u{2018}{title}\u{2019} into the current vault"),
            cx,
        );
```

**A rotation warning can be active in the unlocked session** · `crates/vault-app/src/state/rotation.rs:185–191`

A completed rotation whose durability is uncertain generates a warning. The fresh-session completion displays it at lines 600–610.

```rust
fn outcome_toast(old_blobs_left: usize, durable: bool) -> Toast {
    if durable {
        Toast::window(replaced_message(old_blobs_left))
    } else {
        Toast::danger(NOT_DURABLE)
    }
}
```

**Ordinary text becomes part of the retained warning** · `crates/vault-app/src/state.rs:1138–1145`

The app appends the title-bearing copy notification to the existing warning and keeps the warning’s classification.

```rust
if !toast.danger && self.danger_toast_showing() {
    if !self.toast_held
        && let Some(current) = self.toast.as_mut()
        && !current.message.contains(toast.message.as_ref())
    {
        current.message = format!("{} {}", current.message, toast.message).into();
    }
    return false;
```

**Lock preserves the full warning text** · `crates/vault-app/src/state.rs:1705–1711`

The lock handler clears ordinary notifications and retains the combined text of a current warning.

```rust
// Overlays of the unlocked session go first, so a "could not save" toast set
// below survives onto the unlock screen. A standing danger toast stays.
if !self.danger_toast_showing() {
    self.toast = None;
    self.toast_dismiss = None;
    self.toast_held = false;
}
```

**The unlock screen accepts the retained notification** · `crates/vault-app/src/root.rs:422–429`

Outside the main screen the message passes the display filter. The root displays the full message in the warning at lines 466–477.

```rust
let toast = state
    .toast
    .as_ref()
    .filter(|t| self.screen != Screen::Main || t.place == ToastPlace::Window)
    // Not over the unlock card while the unlock finish plays: the unlock's own
    // toasts (weak KDF, format upgrade) show with the items.
    .filter(|_| state.unlock_finish.is_none())
    .map(|t| (t.message.clone(), t.danger));
```

**A successful lock leaves the retained message in place** · `crates/vault-app/src/state.rs:2242–2247`

A clean lock after a successful save produces no replacement notification. The prior warning survives the transition.

```rust
    // Not expected (a failed save leaves the vault dirty); still say the save failed.
    (LockOutcome::Clean, Some(e)) => Some(Toast::window(format!(
        "Could not save before locking ({e})."
    ))),
    (LockOutcome::Clean, None) => None,
}
```

<a id="finding-82"></a>

### Finding 82. CLI repair can prune another vault key’s damaged-file evidence

**Low severity** · **High confidence** · Incorrect isolation of per-vault recovery files (CWE-668)  
Rule `improper-resource-isolation` · Source entries R32.3

Two packages with the same vault ID and different keys share a CLI directory for damaged primary files. A repair in one package counts the other package’s incident files toward its five-file limit and can delete them. The normal authenticated snapshot retention check does not run on this separate path.

**Root cause**

The CLI chooses a root common to all its vaults. The storage layer appends the vault ID, which can be shared across different keys. When preserving damaged input, the quota collector counts regular incident files by name and removes older entries. Only the current session’s first incident is protected.

**Assessment**

- Severity — The extra authority is limited to deleting damaged-file copies retained for forensic or manual recovery. Affected packages must share their vault ID and local backup root, and the CLI must repair enough distinct incidents to exceed the limit. Normal snapshots and live credentials are outside this deletion path.
- Confidence — The directory, file selector, per-session protection and unlink are explicit. Source review establishes deletion of the incident file; how much original data could be recovered from any such file is unknown.

**Validation limits**

- Requires shared local backup storage for the two same-ID lineages and repair activity while using the affected CLI or library configuration. The desktop normally separates the owner from foreign sessions. Incident copies may already be unopenable.

**Suggested fix**

Partition damaged-file storage and its retention quota by authenticated vault-key identity. Keep legacy copies whose ownership is unknown outside automatic pruning.

**Regression tests from the checkpoint**

- Verify that exceeding the damaged-file quota under one key leaves the incident files of a second key with the same vault ID intact.

#### Code evidence

**CLI selects the common backup location** · `crates/vault-cli/src/main.rs:733–736`

A package opened from the CLI uses the same configured backup root as other packages.

```rust
fn open_synced(path: &Path, password: &SecretString) -> Result<SyncedVault> {
    let mut sv = SyncedVault::open(path, device_id()?, Arc::new(NoopHooks)).map_err(sync_err)?;
    sv.set_backups_dir(backups_root());
    sv.unlock(password).map_err(sync_err)?;
```

**Only the public vault ID selects the directory** · `crates/vault-sync/src/synced.rs:1216–1220`

Two authenticated sessions with the same file ID and different keys resolve to the same directory.

```rust
/// `<backups root>/<vault id>`, if a backups folder is set.
pub fn backups_vault_dir(&self) -> Option<PathBuf> {
    let id = self.locked.vault_id().to_string();
    self.backups_root.as_ref().map(|d| d.join(id))
}
```

**Repair uses the shared directory and its current-session protection** · `crates/vault-sync/src/synced.rs:920–925`

The session passes its first damaged file as the sole protected path. It has no reference to a different session’s protected copy.

```rust
let name = package::vault_name(&self.path);
let protect = self.first_damaged.as_deref();
match backup::keep_damaged(&dir, &name, &read.bytes, SystemTime::now(), protect) {
    Ok(Some(path)) => {
        tracing::info!(path = %path.display(), "kept the damaged vault file");
        self.first_damaged.get_or_insert(path);
```

**The collector selects incident files by name** · `crates/vault-sync/src/backup.rs:1052–1060`

File type and the incident filename determine membership. The owner session or key has no representation in the quota.

```rust
let mut out = Vec::new();
for entry in entries.take(MAX_DIR_ENTRIES) {
    let entry = entry.map_err(|e| SyncError::io(dir, e))?;
    let Some((at, seq)) = entry.file_name().to_str().and_then(parse_damaged_name) else {
        continue;
    };
    match entry.metadata() {
        Ok(m) if m.is_file() => out.push(((at, seq), entry.path(), m.len())),
        _ => continue,
```

**The incident quota removes older files** · `crates/vault-sync/src/backup.rs:1122–1133`

Once enough newer incident copies exist, files from either key can occupy the deletion positions.

```rust
let all = damaged_copies(dir)?;
let protected = protect.filter(|p| all.iter().any(|(_, q, _)| q == p));
let room = MAX_DAMAGED_COPIES - usize::from(protected.is_some());
let others = all
    .iter()
    .filter(|(_, q, _)| Some(q.as_path()) != protected);
for (_, old, _) in others.skip(room) {
    if *old == path {
        continue;
    }
    if let Err(e) = fs::remove_file(old) {
        tracing::warn!(path = %old.display(), error = %e, "could not prune an old damaged copy");
```

**Other locations cited by the checkpoint**

- `crates/vault-sync/src/synced.rs:1217–1219`

<a id="severity-informational"></a>

## Informational severity (2)

<a id="finding-49"></a>

### Finding 49. The strength meter can label an eight-character password Good when its entropy is at most Fair

**Informational severity** · **High confidence** · Security indicator accuracy  
Rule `generated-password-strength-estimate` · Source entries R11.3

With all four character classes enabled and ambiguous characters excluded, the meter assigns an eight-character password 51.00 bits and labels it Good. Counting the strings the generator can actually produce gives an upper bound of 49.81 bits, within the app’s Fair range.

**Root cause**

The generator first chooses one character per class and shuffles its result. The preview instead counts all unrestricted strings of the same length and passes the estimate to the strength label.

**Assessment**

- Severity — There is a verified decision-facing discrepancy. No unauthorized capability or authentication bypass was established.
- Confidence — The numerical upper bound follows from the class sizes, output length and mandatory inclusion of every enabled class.

**Validation limits**

- The generator uses OS randomness. This issue concerns guidance. The master-password acceptance check uses a separate estimator.

**Suggested fix**

Use a conservative estimate for the actual generation distribution, or sample uniformly from the permitted outputs and calculate entropy from that set.

**Regression tests from the checkpoint**

- Check the displayed category at eight characters with all four classes and ambiguous characters excluded.

#### Code evidence

**The desktop permits eight characters** · `crates/vault-app/src/state/generator.rs:14–15`

The eight-character case is selectable in the normal desktop generator.

```rust
pub const LENGTH_RANGE: RangeInclusive<usize> = 8..=64;
pub const WORDS_RANGE: RangeInclusive<usize> = 3..=8;
```

**Every enabled class contributes at least one character** · `crates/vault-core/src/generator.rs:122–129`

This constraint eliminates candidate strings from the output space.

```rust
let mut chars: Zeroizing<Vec<char>> = Zeroizing::new(Vec::with_capacity(length));
for class in &classes {
    chars.push(class[OsRng.gen_range(0..class.len())]);
}
while chars.len() < length {
    chars.push(pool[OsRng.gen_range(0..pool.len())]);
}
chars.shuffle(&mut OsRng);
```

**The estimate counts every sequence in the combined alphabet** · `crates/vault-core/src/generator.rs:181–184`

The formula includes strings that omit a required class.

```rust
pub fn generated_bits(spec: &PasswordSpec) -> f64 {
    let pool: usize = spec_classes(spec).iter().map(Vec::len).sum();
    let length = spec.length.max(spec.min_length());
    (pool as f64).log2() * length as f64
```

**The estimate crosses the Good threshold** · `crates/vault-app/src/ui.rs:916–922`

An entropy of 50 bits is the boundary between the two displayed categories.

```rust
pub fn strength_label(bits: f64) -> (&'static str, u8) {
    match bits {
        b if b <= 0. => ("Empty", 0),
        b if b < crate::audit::WEAK_BELOW_BITS => ("Weak", 0),
        b if b < 50. => ("Fair", 1),
        b if b < 56. => ("Good", 2),
        _ => ("Strong", 3),
```

<a id="finding-57"></a>

### Finding 57. The README promises stronger screen-capture protection than Vault implements

**Informational severity** · **High confidence** · Inaccurate documentation of a security control  
Rule `overstated-screen-capture-protection` · Source entries R13.4

The README tells users that Vault excludes its windows from screen capture. The platform wrapper and the macOS specification both describe this control as best effort. A user deciding whether to display credentials during screen sharing receives conflicting guidance.

**Root cause**

User-facing documentation omits the limitation explicitly recorded for the only native sharing control applied to the window.

**Assessment**

- Severity — The discrepancy affects a user's disclosure decision. The reviewed source establishes no additional capture capability or observed disclosure.
- Confidence — The README, implementation comment, API call and repository specification directly establish the discrepancy.

**Validation limits**

- No screen capture or macOS version-specific behavior was tested.

**Suggested fix**

Qualify the README so users know a screen share or recording may include Vault windows even when the setting is active.

**Suggested regression tests added for this handoff**

- Review the README and any user-facing capture-protection copy against the platform wrapper's best-effort contract. Check that they explain the possibility of capture during screen sharing or recording.
- For a release check, document observed behavior with a dummy vault on supported macOS versions. Keep platform-specific observations separate from the protection promised to users.

#### Code evidence

**User-facing capture guidance** · `README.md:62`

A user evaluating screen sharing reads a categorical assertion.

```markdown
The app excludes its windows from screen capture. For screenshots in debug builds only, set `VAULT_ALLOW_SCREEN_CAPTURE=1`. Release builds ignore it.
```

**Capture setting** · `crates/vault-macos/src/window.rs:45–46`

The wrapper applies the sharing-type setting.

```rust
pub fn exclude_window_from_capture(window: &objc2_app_kit::NSWindow) {
    window.setSharingType(objc2_app_kit::NSWindowSharingType::None);
```

**Implementation's stated limit** · `crates/vault-macos/src/window.rs:12–13`

The code documents the unsupported reliance that the README omits.

```rust
//! We set it as best effort only. It must not be relied on, or described to
//! users, as protection against screenshots or screen recording.
```

**Other locations cited by the checkpoint**

- `README.md:62`

<a id="review-map"></a>

## Appendix. Source review map

Each row lists the consolidated finding number for each original entry, in the original review’s order. The review numbers are Daybreak’s saved identifiers; gaps correspond to reviews outside the completed set.

| Review | Original entries | Consolidated findings in source-entry order |
|---|---:|---|
| R01 | 15 | [1](#finding-1), [2](#finding-2), [3](#finding-3), [4](#finding-4), [5](#finding-5), [6](#finding-6), [7](#finding-7), [8](#finding-8), [9](#finding-9), [10](#finding-10), [11](#finding-11), [12](#finding-12), [13](#finding-13), [14](#finding-14), [15](#finding-15) |
| R02 | 15 | [1](#finding-1), [5](#finding-5), [16](#finding-16), [15](#finding-15), [4](#finding-4), [8](#finding-8), [3](#finding-3), [14](#finding-14), [2](#finding-2), [17](#finding-17), [18](#finding-18), [19](#finding-19), [20](#finding-20), [13](#finding-13), [9](#finding-9) |
| R03 | 17 | [17](#finding-17), [1](#finding-1), [2](#finding-2), [16](#finding-16), [6](#finding-6), [21](#finding-21), [15](#finding-15), [4](#finding-4), [20](#finding-20), [22](#finding-22), [23](#finding-23), [14](#finding-14), [24](#finding-24), [9](#finding-9), [25](#finding-25), [5](#finding-5), [26](#finding-26) |
| R04 | 15 | [17](#finding-17), [1](#finding-1), [23](#finding-23), [2](#finding-2), [3](#finding-3), [27](#finding-27), [13](#finding-13), [9](#finding-9), [24](#finding-24), [11](#finding-11), [28](#finding-28), [4](#finding-4), [15](#finding-15), [14](#finding-14), [5](#finding-5) |
| R05 | 3 | [29](#finding-29), [30](#finding-30), [31](#finding-31) |
| R06 | 2 | [32](#finding-32), [33](#finding-33) |
| R07 | 7 | [33](#finding-33), [29](#finding-29), [32](#finding-32), [34](#finding-34), [35](#finding-35), [36](#finding-36), [37](#finding-37) |
| R08 | 6 | [38](#finding-38), [29](#finding-29), [39](#finding-39), [40](#finding-40), [41](#finding-41), [42](#finding-42) |
| R09 | 2 | [43](#finding-43), [44](#finding-44) |
| R10 | 2 | [45](#finding-45), [46](#finding-46) |
| R11 | 5 | [47](#finding-47), [48](#finding-48), [49](#finding-49), [50](#finding-50), [51](#finding-51) |
| R12 | 2 | [52](#finding-52), [53](#finding-53) |
| R13 | 5 | [54](#finding-54), [55](#finding-55), [56](#finding-56), [57](#finding-57), [58](#finding-58) |
| R14 | 1 | [59](#finding-59) |
| R16 | 2 | [60](#finding-60), [61](#finding-61) |
| R17 | 4 | [62](#finding-62), [63](#finding-63), [64](#finding-64), [65](#finding-65) |
| R19 | 3 | [66](#finding-66), [67](#finding-67), [68](#finding-68) |
| R20 | 3 | [69](#finding-69), [66](#finding-66), [70](#finding-70) |
| R21 | 1 | [71](#finding-71) |
| R22 | 2 | [72](#finding-72), [73](#finding-73) |
| R23 | 2 | [71](#finding-71), [73](#finding-73) |
| R24 | 1 | [74](#finding-74) |
| R25 | 1 | [75](#finding-75) |
| R26 | 1 | [76](#finding-76) |
| R27 | 1 | [77](#finding-77) |
| R28 | 1 | [75](#finding-75) |
| R29 | 2 | [78](#finding-78), [79](#finding-79) |
| R30 | 2 | [80](#finding-80), [79](#finding-79) |
| R31 | 1 | [79](#finding-79) |
| R32 | 3 | [81](#finding-81), [79](#finding-79), [82](#finding-82) |
