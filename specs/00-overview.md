# 00 — Overview

## Goal

A native macOS password manager, written in Rust, no webview. Single-user, local-first. Vault is one encrypted file the user can put anywhere — a local folder, iCloud Drive, or a Dropbox folder — and the app keeps it consistent across machines and keeps rotating backups.

Visual target: 1Password 8 level of polish. Three-column layout, keyboard-first, dark/light.

## Non-goals (v1)

- Browser extension / autofill
- Mobile
- Multi-user sharing, organisations
- Server-side sync, accounts, telemetry
- Windows/Linux (keep `vault-core` and `vault-sync` portable anyway; only `vault-macos` and `vault-app` are allowed macOS-only deps)
- macOS 14 or earlier. Minimum is macOS 15 (needed for passkey PRF).
- Hardware keys (YubiKey HMAC-SHA1, FIDO2 hmac-secret) and key files. Dropped from the roadmap; see `docs/research/2026-10-29-hardware-key-and-unlocked-state.md`.
- Network access of any kind, so no leaked-password ("compromised") checks.
- Backups of attachments. Snapshots cover the vault file only (`03` §1.1); attachments are capped at 100 MB each.

## Threat model

Protects against:

- Stolen or lost laptop (vault at rest)
- Compromised cloud storage account (attacker gets the file)
- Offline brute force of the master password (Argon2id, calibrated ≥ 500 ms on the user's machine)
- Tampering with the vault file: modified items, swapped items between vaults, deleted or rolled-back individual items, a replaced or re-stamped header (per-item AEAD with AAD + encrypted manifest + header digest). Replacing the WHOLE file with an older complete copy is NOT detected (no external freshness anchor); the old copy is itself authentic and opens. Accepted limit.
- Casual clipboard snooping (concealed pasteboard type, current-host-only so nothing reaches Universal Clipboard, auto-clear)
- Weak or reused item passwords (local audit: weak < 36 bits (05 §2.1), reused across items; master password minimum 50 bits)

Does **not** protect against:

- Malware or a keylogger on an unlocked machine
- A user with a weak master password
- Someone with physical access to an unlocked session

Unlock factors (master password, Touch ID, passkey) protect the file at rest and in transit only. While the vault is unlocked the vault key and decrypted items are in process memory; the controls for that window are auto-lock (idle, sleep, screen lock, user switch), zeroize on lock, hardened runtime without debugging entitlements, clipboard hygiene, and best-effort screen-capture exclusion.

Explicitly accepted leaks in the file format: number of items, item UUIDs, per-item last-modified timestamps, vault creation time. Everything else — titles, URLs, usernames, notes, tags, field names — is encrypted.

## Architecture

```
┌──────────────────────────────────────────────────┐
│ vault-app (gpui)                                 │
│   views · state · actions · keymap · theme       │
├────────────────────┬─────────────────────────────┤
│ vault-sync         │ vault-macos                 │
│  atomic write      │  Keychain / Secure Enclave  │
│  watcher + merge   │  Touch ID                   │
│  backup rotation   │  NSPasteboard               │
│  conflict copies   │  iCloud eviction            │
├────────────────────┴─────────────────────────────┤
│ vault-core (pure, no I/O)                        │
│  format · crypto · items · merge · totp · gen    │
└──────────────────────────────────────────────────┘
```

Rules of dependency: `vault-core` depends on nothing in the workspace. `vault-sync` and `vault-macos` depend on `vault-core`. `vault-app` and `vault-cli` depend on all three.

## Key decisions (do not relitigate without a spec change)

| Decision | Choice | Why |
|---|---|---|
| Vault format | Own binary format, CBOR payloads (`01-vault-format.md`) | Simpler than KDBX4, designed for field-level merge |
| KDF | Argon2id, params stored in header | Standard, memory-hard |
| AEAD | XChaCha20-Poly1305 | 24-byte random nonces, no nonce-counter state to get wrong |
| Serialization | CBOR via `ciborium` | Schema-tolerant, compact, no reflection |
| Granularity | Per-item encryption | Enables merge without re-encrypting whole file; swap detection via AAD |
| Sync model | File-based; cloud providers are just folders | iCloud / Dropbox / local folder are the same code path |
| Merge | Field-level last-write-wins + tombstones | Good enough for one user on 2–3 devices; no CRDT library |
| UI | gpui + gpui-component, pinned versions | GPU-rendered, own widgets, closest to 1Password look without a webview |
| Unlock factors | Master password (required). Touch ID convenience unlock via Secure Enclave (phase 4). Passkey unlock via the WebAuthn PRF extension (after phase 5, macOS 15). Hardware keys and key files: dropped. | Scope |
| Forward compatibility | Readers preserve unknown slot kinds, item kinds, field kinds, and map keys (`01` §9) | A build opens a file of its own format that a newer build only extended with optional keys or new enum strings. This build reads format 5 only: it refuses a file labelled 1 to 4 as a previous format version that is no longer supported, never writing over it, and upgrades nothing; `bc31ec9` is the last build that reads and upgrades 1 to 4 (01 §1, §9, 03 §3, 05 §2.2) |

## Phases and acceptance criteria

### Phase 1 — core + CLI
- `vault-core` implements `01-vault-format.md` and `02-core-api.md`
- Round-trip test: create → add 100 items → serialize → parse → unlock → equal
- Tamper tests: flip a byte in header, in item ciphertext, in manifest, drop an item, swap an item into another vault — all must fail with the right error
- KDF calibration function works
- `vault-cli`: `init`, `add`, `get`, `list`, `rm`, `totp`, `gen`, `export`, `import --format csv`, and the dev-tool commands `attach`, `edit` and `sync` (rules under "CLI rules" below)
- Format fixture `tests/fixtures/v5-basic.vault` committed with its password in the test (01 §8)

#### CLI rules

- **`edit`** changes title, favorite, tags and icon, and sets, adds and removes fields.
  - Command-line values are visible in process listings; `--set-env` takes a secret from an environment variable instead.
  - A new field that `--set-env` names is created as a password field.
  - A name that a same-command `--add` declares is filled instead of doubled, by `--set` too.
  - A `--set` and a `--set-env` naming one field in one command are refused before any change.
  - A `--set-env` into an existing or declared field that is not a password field is carried out and prints `warning: field "<name>" is not a password field; its value will be shown` on stderr after the save.
  - A variable whose value is not valid UTF-8 is refused by name, for `--set-env` and `--password-env`.
- **`sync`** starts the watcher, polls until the queue is empty, absorbs conflict copies and saves only if something changed. It fails with "not converged" if any problem was reported. A conflicted package kept waiting for its blobs (03 §6 step 4; one absorbed later in the same run converged and is not) and a copy left in place as a key offer (03 §6 "Key offers") are problems: each gets its own line on stderr, the offer's line saying whether taking it would replace this vault's key or merge changes made under another key while the vault keeps its own, and `--accept-key` merges the offered copies. A run is a fresh handle with one password unlock, so it gives the password to at most one poll's worth of copies (03 §6 step 2): copies behind copies the password cannot open are reported as unmergeable and the run exits "not converged"; they are reached only once the copies in front are removed, or by the app, whose later unlocks take copies that may need the password first.
- **Format label first.** Every command that opens an existing vault reads its file's format label before it asks for the master password: a file labelled with a previous or a newer format version is refused with the same text as after a password, and no password is asked for.
- **Device id.** `VAULT_DEVICE_ID` overrides the stored device id for one process.
- **Concurrent edits.** Concurrent CLI edits of one item from several processes are last-writer-wins per attribute, and callers serialise them (03 §5).
- **Sync errors on save.** Every mutating command except `sync` (which has its own report) prints each sync error raised by its save, such as a refused or failed backup snapshot (03 §4), to stderr as a one-line `warning: …`. This does not change the exit code, which only a failed save makes non-zero.
- **KDF.** `vault init --kdf-test-params` is hidden from `--help` and requires `VAULT_DEV_KDF=1`. Opening a vault whose KDF is below the recommended floor (02 `below_recommended`) prints a one-line warning on stderr.
- **`export`** syncs its output to disk and removes a partial file on a failed write.
- **`attach get`**
  - It decrypts into a hidden private temp beside the target (`.vault-attach-<16 hex>.tmp`) and gives the file its name, without replacing anything, only after the whole attachment has authenticated.
  - A later CLI write into that folder removes such a temp left by a killed run once it is 10 minutes old.
  - An existing target, a dangling symlink included, is refused before the attachment is opened.
  - The published file carries the macOS quarantine mark (04 §4c), and the folder is synced after publishing.
  - On a volume without hard links the target is created exclusive and empty and filled from the authenticated temp (a reader can see it partly written, never unauthenticated; a failed copy removes it).
- **Tags.** `add` and `edit` refuse a tag longer than 256 bytes (`tag is longer than 256 bytes`) before any change.
- **Item arguments.** An item argument that parses as a full UUID is only ever an id: a deleted item's id gives `item <uuid> is deleted`, an unknown one the not-found error, never a title lookup. An id prefix that matches a deleted item's id is reported as deleted, or as ambiguous when a live item also matches by title or prefix.
- **Card numbers** in default output follow the app's card rule (05 §2.3: non-sensitive kinds only; card tag or the legacy `kind: card` extra).

### Phase 2 — app skeleton
- Unlock screen, three-column layout, item list with search, item detail, edit, password generator, TOTP code with countdown
- Auto-lock on idle (default 5 min) and on screen lock/sleep
- Keyboard: `⌘F` search, `⌘N` new, `⌘E` edit, `⌘⇧C` copy password, `⌘L` lock, `↑↓` navigate, `⏎` open
- Light and dark theme

### Phase 3 — sync + backup
- `03-sync.md` fully implemented
- Test: two in-memory "devices" edit different fields of the same item, both write, both merge → both converge
- Test: conflicted-copy file is absorbed and moved to backups
- Backups rotate per policy

### Phase 4 — macOS integration
- Touch ID unlock via Secure Enclave wrapped key
- Pasteboard concealment and auto-clear
- iCloud eviction handling
- Signed and notarized `.app` produced by `scripts/package.sh`

### Phase 5 — polish
- Empty states, animations, drag-to-reorder, icons/favicons (bundled, no network), onboarding

## Testing roadmap (future considerations, not scheduled)

Unit tests plus diff-based code and security review missed two cross-device defects that an independent spec-derived bug hunt found. Beyond the manual `bug-hunter` agent, the following would add independent lenses, in order of value:

1. **Continuous integration**: a macOS job on every push running `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, plus a nightly long job for the items below. Nothing runs today unless someone runs it.
2. **Property tests for the merge laws** — done (`proptest`). Over random edit scripts on fleets of devices with skewed, sometimes backwards-running clocks:
   - the laws of the format 5 item merge (`docs/format-5-design.md` §5; in-crate, `vault-core/src/vault/laws5_tests.rs`): a merge is commutative to the byte and idempotent, and every step leaves a sound file; N devices are equal after N rounds and silent from then on; a pair of id and stamp never names two records on one device; a replay of an earlier file changes nothing;
   - the history laws (in-crate, `history_laws5_tests.rs`): no value is lost, a deleted entry never returns, merge orders agree, and a replay over a full history evicts nothing;
   - the two-merge law (02 guarantee 6) and the convergence of headers and keys under random rotations (`vault-core/tests/merge_props.rs`).

   Both high-severity external findings were violations of merge laws.
3. **Fuzzing the parsers** (`cargo-fuzz`) — done for the vault file format, the inner payload, the importers and the merge. Targets are in `fuzz/fuzz_targets/`:
   - `vault_parse`: the vault file format. It also asserts that an accepted file re-parses after `VaultFile::to_bytes()` and is a fixpoint on the second write.
   - `inner_payload`: decodes under every version from 5 up to `FORMAT_VERSION`.
   - `vault_unlock_key`: patches format 5 fixtures and unlocks them with their real keys, requiring serialise, parse and unlock to succeed again with equal items whenever the patched file opens.
   - `vault_unlock_password`: patches the plaintext header of format 5 fixtures and splices slots in, then unlocks by password (the path the key-path targets miss), and requires the same items and a serialisation that opens again.
   - `merge_pair`: runs random mutation scripts on two copies of a format 5 fixture (`v5-twin-base`) with clocks that can run backwards. It requires convergence within the rounds the property tests allow for same-stamp ties, a fixpoint after it, and results that serialise and open again. A pair must also merge to equal items in both directions, and the result must not change when merged with either input again (the format 5 laws).
   - `import_1pux`, `import_1pux_json`, `import_csv`, `totp_uri`, `attachment_blob`, `export_csv_roundtrip`.

   Each wave gets a fixed time budget. Seeds are committed under `fuzz/seeds/<target>/` (byte-identical from `fuzz/seed.sh`, which copies them into the gitignored `corpus/`). Not fuzzed: QR decoding (ImageIO on the main thread) and restore.
4. **Multi-device simulation** in vault-sync: randomised interleavings of edits, saves, locks and conflict copies of both shapes, compared against a reference model.
5. **Mutation testing** (`cargo-mutants`) on vault-core and vault-sync per wave, listing tests that do not bite.
6. **Spec traceability** — done (`docs/spec-traceability.md`): a table mapping every guarantee in 02 and 03 to a named test. Refresh it when a spec section or test file changes.
7. **Golden screenshots**: compare headless renders of each screen against stored images to catch visual regressions.
