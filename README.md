<p align="center"><img src="assets/icon/vault-256.png" width="128" alt="Vault icon"></p>

# The Vault

A native macOS password manager in Rust: efficient, local-first, and one encrypted file you can put anywhere.

## Status

**Vault is an AI-assisted project. Its code and file format have been through repeated security reviews and bug hunts by frontier AI models, and the findings were fixed or documented. It has not had an independent human security audit or any compliance certification, so do not rely on it alone for your most important secrets.**

Pre-release and not yet signed or notarized. It is built and reviewed by an agent pipeline and tested by the owner on macOS.

## Features

- Three-column, keyboard-first UI in light and dark themes (gpui, no webview)
- Touch ID unlock through a Secure Enclave wrapped key (not yet verified on hardware: it needs a signed build with a keychain access group, and it fails closed until then)
- TOTP codes with a countdown, including QR-code import from an image file
- Password and passphrase generator
- Hold ⌥ to reveal every masked value of the shown item, in the main window or an item window
- Tags, search, and weak or reused password warnings (local audit)
- File attachments, encrypted per file, up to 100 MB each
- Item icons: a Lucide symbol searchable from the full catalog, a colour, or a custom image chosen per item; a letter avatar otherwise
- Field icons: an optional symbol next to any field name, chosen from the same symbol set
- Sync through any folder (iCloud Drive, Dropbox, NAS) with field-level merge and conflict-copy absorption
- Rotating encrypted backups of the vault file (attachments are not backed up; a backup takes a retention slot only after its header is checked, and nothing is deleted until the replacing backup authenticates under the vault key)
- Recently Deleted: deleted items can be recovered for 30 days, then they are permanently removed
- Import from CSV and 1Password (1PUX)
- Forward-compatible file format: unknown slot, item, and field kinds are preserved
- Command-line tool for scripting and debugging

## Security in brief

- Master password goes through Argon2id, calibrated to at least 500 ms on your machine (memory is capped at 1 GiB; a vault below the 64 MiB / 3-pass floor, which only the hidden developer flag can produce, is flagged at open)
- Each item is encrypted with XChaCha20-Poly1305 and authenticated metadata, so swapped or rolled-back items are detected, across merges too (replacing the whole file with an older complete copy is not; see the threat model)
- The manifest is encrypted, and subkeys are derived with HKDF
- Vault encryption uses RustCrypto crates, with no custom primitives
- The file reveals, without the password: the item count, item UUIDs, last-modified and creation times, each item's ciphertext length (which tracks content size), the key slot kinds (so whether Touch ID is enrolled) and when each was created, the time and device id of the last credential change, and the KDF parameters; the package folder also shows the number and sizes of attachments and the names and times of backups

Not protected: malware or physical access on an unlocked session, and a weak master password. Unlock factors protect the file at rest only.

See the threat model in [specs/00-overview.md](specs/00-overview.md) and the notes in [docs/research/](docs/research/).

## Requirements

- macOS 15 or later
- Rust, at the version pinned in `rust-toolchain.toml` (rustup picks it up automatically)
- Xcode command line tools

## Build and run

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
cargo run -p vault-app
cargo run -p vault-cli -- --help
```

The tests never read or write your clipboard, but the pasteboard tests check that it did not change while they ran, so copying something during `cargo test` can fail them falsely. The packaging and two-Mac scripts have their own checks: `bash scripts/tests/scan_1205_e7.sh`.

The merge property tests run 24 cases per law by default; set `VAULT_PROPTEST_CASES=500` for a deeper pass (`cargo test -p vault-core --test merge_props`).

The app asks macOS to leave its windows out of screen capture. This is best effort only: Apple documents the setting as legacy, and it must not be relied on to hide vault content. For screenshots in debug builds only, set `VAULT_ALLOW_SCREEN_CAPTURE=1`. Release builds ignore it.

## CLI quick example

```sh
export VAULT_FILE=~/Documents/personal.vault
cargo run -p vault-cli -- init
cargo run -p vault-cli -- add --template login --title GitHub --username me --password-field --totp-field
cargo run -p vault-cli -- get GitHub --reveal
cargo run -p vault-cli -- totp GitHub
cargo run -p vault-cli -- attach add GitHub ./recovery-codes.txt
```

Other subcommands: `list`, `rm`, `edit`, `gen`, `export`, `import`, `sync`, `upgrade`, and `attach list|get|rm`. Use `--password-env <VAR>` to read the master password from the environment in scripts. Values given on a command line are visible in process listings, so `edit` takes secrets from the environment with `--set-env <field>=<VAR>`; a field it creates is a password field. `init` refuses a master password under 50 bits unless `--allow-weak` is given.

## Packaging

```sh
scripts/package.sh --skip-sign --skip-notarize   # unsigned local bundle
scripts/package.sh --dry-run                     # print the signing commands only
```

Output goes to `target/package/` as `Vault.app`, a `.dmg`, and `Vault.app.dSYM` (crash symbols, kept out of the bundle). The script builds with `cargo build --profile dist` (fat LTO, stripped binary; see `[profile.dist]` in `Cargo.toml`), which is slower than `--release`; use `--release` for day-to-day builds. A signed build needs a Developer ID identity in `VAULT_SIGN_IDENTITY` and a notarytool keychain profile in `VAULT_NOTARY_KEYCHAIN_PROFILE`. The entitlement checker (`scripts/check-entitlements.sh`) refuses builds with weakened hardened-runtime entitlements. Details are in [scripts/README.md](scripts/README.md).

## Vault file layout

- `<name>.vault/`: a macOS package (one Finder item) containing:
  - `vault.bin`: the encrypted vault file
  - `attachments/`: encrypted attachment blobs, one immutable file each
- Backups are not in the package: each Mac keeps its own rotating snapshots of `vault.bin` in `~/Library/Application Support/dev.vault.app/backups/<vault id>/`. A provider's conflicted copy is merged and then deleted.

## Updating to the format 5 build

- The first unlock with your master password upgrades the vault to format 5. From then on a Mac still on an older build cannot open it until that Mac is updated, so update every Mac that syncs the vault.
- The upgrade switches Touch ID off. Enable it again in Settings on each Mac.
- Update every Mac before you change the master password or replace the vault key: such a change made on a Mac still on the older build can be undone when another Mac upgrades the vault.

More in the release notes at the end of `docs/format-5-design.md`.

## Known limitations

- Attachments are not backed up. A restored backup may reference blobs that no longer exist, and the app shows them as missing.
- Vault format 5 (since 2026-12-19: every field value carries an id, so history, deletions of history and merges follow the value and no longer its timestamp; see `docs/format-5-design.md`) is written for new vaults, on top of format 4 (since 2026-11-30: the manifest also binds the bytes of every record, and replacing the vault key raises a counter so that an older header cannot win a merge; on top of format 3's binding of every plaintext header key and every record's unknown keys, and format 2's fields identified by id with duplicate and empty field names allowed). A format 1, 2, 3 or 4 vault keeps its version until it is upgraded, which the app does automatically on the next password unlock (Touch ID must then be enabled again) and the CLI does with `vault upgrade`. After the upgrade a device still running an older build cannot open the file until it is updated. Until the upgrade, an older build opening the same format 1 file still merges fields by name and can drop a second field with the same name.
- HEIC images have no in-app preview. PNG previews ignore the image's own colour profile and EXIF orientation.
- CSV export is unencrypted and holds titles, usernames, passwords, one-time-code secrets, URLs and notes only. A username, URL or notes field that is masked (a password or PIN field with that name) is left out of the file.
- In a vault below format 5, password history is merged by timestamp: a history entry you deleted can come back when a device that had not yet synced merges an older copy of that field. Format 5 records each deletion against the value's id, so it stays deleted; an item keeps at least 256 such records, and past that the oldest are dropped (`docs/format-5-design.md`, "Marker cap").
- After updating from a build before 2026-12-07, each Mac asks for the master password once before Touch ID is offered again.
- A vault file is limited to 64 MiB and each field value to 1 MiB; the app refuses to save past the limit and shows a banner until large notes are removed (also from Recently Deleted). 1Password exports are read up to 1 GiB; CSV files up to 64 MiB.
- No leaked-password checks, because the app never uses the network.
- No YubiKey, hardware key, or key file support for unlocking a Vault file.
- No KeePass (KDBX) import: export from KeePass to CSV and import that.
- Passkey unlock needs macOS 15 and is planned but not implemented yet.

## Project layout

```
Cargo.toml            workspace
crates/vault-core     format, crypto, items, merge, TOTP, generator, import/export
crates/vault-sync     file watching, atomic write, backup rotation, conflict handling
crates/vault-macos    Keychain, Touch ID, Secure Enclave, pasteboard, iCloud eviction
crates/vault-cli      thin CLI over core+sync (dev/debug tool, also phase-1 deliverable)
crates/vault-app      gpui app
specs/                the specs
```

## Specs and docs

- [specs/](specs/): start with `00-overview.md`, then the spec for the crate you touch (format, core API, sync, macOS, UI)
- [docs/research/](docs/research/): research notes behind scoping decisions
- [docs/two-device-sync-checklist.md](docs/two-device-sync-checklist.md): manual two-Mac sync test plan (iCloud Drive and Dropbox) for what `scripts/sync-lab.sh` cannot exercise
- [docs/qa/](docs/qa/): bug-hunt and security-scan reports
- [docs/spec-traceability.md](docs/spec-traceability.md): every guarantee in specs 02 and 03 mapped to its tests, with the uncovered rules listed
- [CLAUDE.md](CLAUDE.md): working rules for contributors and agents


## License

License: not yet chosen.
