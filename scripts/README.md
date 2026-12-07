# Packaging

Run from anywhere; the script changes to the repo root.

    scripts/package.sh [--skip-sign] [--skip-notarize] [--dry-run]

Output: `target/package/Vault.app` and `target/package/Vault-<version>.dmg`, plus
`target/package/Vault.app.dSYM` (debug symbols for crash symbolication; not shipped in the dmg).
The binary is built with the `dist` profile (fat LTO, one codegen unit, stripped), so it lands in
`target/dist/`, not `target/release/`.

The app icon is `assets/icon/Vault.icns`, built from `assets/icon/vault.svg` by
`assets/icon/build-icns.sh` (uses `rsvg-convert` if installed, else `qlmanage` and `sips`).
If the icns is missing, the script warns and builds an icon-less bundle. After the app is
stapled and the dmg built, the dmg is also signed, notarized and stapled (same credentials).

Required environment variables (checked before building, all missing ones listed):

- `VAULT_SIGN_IDENTITY`: e.g. `Developer ID Application: Name (TEAMID)`
- Preferred (release path): `VAULT_NOTARY_KEYCHAIN_PROFILE`, a profile you create once, outside the script, with the interactive form that prompts for the app-specific password so it is never on a command line: `xcrun notarytool store-credentials <profile> --apple-id <id> --team-id <TEAMID>`. Replaces the next line.
- Not preferred: `VAULT_NOTARY_APPLE_ID`, `VAULT_NOTARY_TEAM_ID`, `VAULT_NOTARY_PASSWORD` (app-specific password); see the last paragraph below.

Flags: `--skip-sign` (also skips notarization) and `--skip-notarize` drop the matching
variables. `--dry-run` prints codesign, notarytool and hdiutil commands without running
them; secrets are never printed.

Entitlements: without `VAULT_TEAM_ID` the app is signed with `entitlements.plist` (empty), exactly
as before. With `VAULT_TEAM_ID` (10-character Team ID) and `VAULT_PROVISION_PROFILE` (path to a
Developer ID `.provisionprofile` for the bundle id), the script renders `entitlements.plist.in`
(application identifier, team identifier, keychain access group: what Touch ID's data-protection
keychain needs), embeds the profile as `Contents/embedded.provisionprofile` and signs. It fails
before building if the profile is missing or its team, App ID or keychain group do not match.
`--skip-sign` ignores both variables. `check-entitlements.sh --render <out>` writes the expected
entitlements (rendered for `VAULT_TEAM_ID`, or the empty file); the check itself requires the
signed app's entitlements to equal that file. Setup and Touch ID verification: `docs/signing.md`.

Notary credentials: use the keychain profile; `submit --wait` then gets only `--keychain-profile <name>` and no secret is on any command line. The Apple ID variables are a non-preferred fallback and print a warning to stderr when used: the script runs `notarytool store-credentials --password ... --no-validate` for a temporary profile (random name), so the password is visible in the process listing for the duration of the command (seconds). `--no-validate` skips the network check of the credentials before saving, which is what would otherwise keep the password there for the whole round trip; bad credentials then show up at the first `submit`. Every `submit --wait` uses `--keychain-profile`. An EXIT trap deletes the temporary profile (best-effort: `security delete-generic-password -s com.apple.gke.notary.tool -a <name>`; if a run is killed, remove a leftover `vault-package-*` entry that way). `--dry-run` shows the credentials as `***`. Whichever form is used, the script copies the `VAULT_NOTARY_*` values into shell variables that are not exported and removes them from its environment before the build starts, so cargo, the build scripts and proc macros of dependencies, codesign and the dmg tools never see them; only the notarytool calls get them (security scan 2026-12-05 finding 50).

Vault files are package directories named `<name>.vault/`. `Info.plist` exports the UTI
`dev.vault.app` (conforms to `com.apple.package` and `public.data`, extension `vault`) and
declares a matching document type with `LSTypeIsPackage`, so Finder shows a vault as a single
file and opens it with Vault. The UTI reuses the app icon (`Vault.icns`); no separate document
icon is bundled. Launch Services reads this when the app is first registered, so a freshly
copied app may need `lsregister -f Vault.app` before existing folders are recognised.

# Sync lab

A one-Mac, multi-device sync lab driven through `target/debug/vault` (`cargo build -p vault-cli` first).

    scripts/sync-lab.sh [--keep] [--scenario NAME]
    scripts/sync-lab.sh --random --seed N --steps M [--keep]

Devices A, B and C each get their own package copy, `HOME` and `VAULT_DEVICE_ID` (the CLI honours that
variable through `vault-macos`), so nothing touches the real profile. `cloud_sync SRC DST` copies
`vault.bin` and the attachment blobs (not backups) with `--delay ms`, `--drop`, `--only vault|blobs`,
and `--conflict sibling|inpackage`, which places the Dropbox/iCloud-style conflict copy instead of
overwriting. Temp dirs live in `scripts/sync-lab/tmp/` (git-ignored) and are removed unless `--keep`.
Output is one PASS/FAIL line per scenario; exit status is non-zero on any FAIL.

Random mode plans every operation in `scripts/sync-lab/model.py` from the model state and random numbers
drawn in the parent shell, so a seed replays (`--selfcheck --seed N --steps M` runs it twice and diffs the
operation logs). The model, fed only by the operations, applies the 03 §5 merge rules; after each full
exchange round both devices must match it (titles, favorites, tags, icons, fields, decrypted attachment
bytes) and each other (including `vault.bin` bytes). Model fields are keyed by name, which stays valid because random mode never renames or re-adds a field. Unsynced edits are tracked from the model's own operations; a lab-dirty, model-clean device (a merge rewrite) is accepted, the reverse fails. The first divergence prints seed, step and lab path.

The receiver runs `vault sync` after every delivery. A delivery is a plain overwrite only when the
receiver has no package, or the sender holds the cloud's current version and the receiver has no unsynced
edits; otherwise it is a conflict copy in one of four shapes (Dropbox-style and numbered, sibling and
in-package). `--scenario NAME` runs one scenario, `--continue` keeps going after a failure, and the lab
directory of a failure is always kept. The script builds `vault-cli` first.

# Audit routine

`cargo audit` runs in two places: the repository root and `qa/spec-checks`. `cargo deny check` stays
root-only.

`package.sh` builds with an explicit `--target-dir target` and deletes the old binary first, so a
`CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET` or cargo-config redirect makes it fail instead of signing a
stale binary. `check-entitlements.sh` reads entitlements with `codesign -d --entitlements - --xml`
only, treats an extraction or parse failure as a failed check, and also rejects the forbidden keys
(get-task-allow, the cs.* injection and debugger keys) independently of the equality check.
- `two-mac/run.sh`: the sync checklist's data scenarios (S1-S6, S10) across two real Macs over ssh and a real Dropbox folder; `--self-test` runs it on one Mac. See `scripts/two-mac/README.md`. It treats everything the other Mac answers as untrusted (security scan 2026-12-05 findings 72, 60, 68): the clock reply must be a plain number of seconds before any arithmetic, the remote scratch path is checked before it is removed, the marker file is never written through an existing name or a symlink, and attachment blobs are copied only as regular `*.bin` files into an `attachments` folder that is a real directory (a symlink there, or a copy that fails, aborts the scenario). `VAULT_TWO_MAC_SOURCE_ONLY=1` is for the tests below only: it lets them load the script's functions, and a real run with it set exits 2.

# Script tests

    bash scripts/tests/scan_1205_e7.sh

Plain bash, no network, no ssh, exit 0 on pass. It covers the checks above with planted input (a crafted clock reply through the real preflight, a symlinked marker and `attachments` folder, an unwritable destination) and runs `package.sh --dry-run` with a `cargo` stand-in that fails if any `VAULT_NOTARY_*` variable reaches it. Its helper shells use the `bash` found on `PATH`, so to prove the scripts under the system shell (bash 3.2) run it with `/bin/bash` first on `PATH`. It does not replace a real `two-mac/run.sh --self-test`, which was last run to completion before these changes (scenarios 1 to 3 passed afterwards; the rest were not re-run).
