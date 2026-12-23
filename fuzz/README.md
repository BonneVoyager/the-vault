# vault-core fuzzing

Coverage-guided fuzzing (cargo-fuzz / libFuzzer) of the vault-core parsers that read
attacker-controlled bytes. This directory is its own Cargo workspace; it is not a member of the
main workspace, and the stable pin in `rust-toolchain.toml` is untouched. Always use
`cargo +nightly fuzz ...` (the `+nightly` overrides the pin for that command only).

## Install

```
rustup toolchain install nightly --profile minimal
cargo +nightly install cargo-fuzz --locked
```

(`cargo install` under the default stable toolchain may be too old for cargo-fuzz's deps.)

## Targets

| target          | entry point                                                             |
|-----------------|-------------------------------------------------------------------------|
| `vault_parse`   | `LockedVault::parse`, header accessors, `unlock_with_kek` (all-zero KEK), `unlock_with_key` with the real keys of `v5-basic.vault` and `v5-from-v4-basic.vault`; an accepted file must re-parse after `format::VaultFile::to_bytes` and the second write must be byte-equal (01 section 1; `LockedVault` has no re-emit of its own, so the target parses with `VaultFile` too); every `Malformed` text is at most 200 characters; oracle: a `Malformed` text of the typed parser's form `<ctx>: duplicate map key Text("<known key>")` for a walked map (`header`, `header.kdf`, `slot`, `record`) means the pre-scan missed a repeated known key (F1, 2026-11-30) and panics. The pre-scan prints the bare name instead |
| `vault_unlock_key` | `v5-meta.vault` (unknown keys at every site: record-level keys and their extras digests) and, separately, `v5-from-v4-basic.vault` (record hashes, derived value ids) and `v5-history.vault` (value ids, a lineage, id markers, a legacy stamp, a tombstone, a stripped shell); items compared as payloads of the vault's version; each patched by the same input (3-byte records: u16 offset, XOR mask), `unlock_with_key` with each fixture's real key; on success `serialize` -> `parse` -> `unlock_with_key` must succeed with equal items. The base is the fixture, not a per-process vault, so a crash reproduces |
| `vault_unlock_password` | `v5-basic`, `v5-meta`, `v5-from-v1-basic`, `v5-from-v4-epoch`, `v5-from-v3-meta`, `v5-history` (`m=8192,t=1,p=1`): extra slots spliced through `VaultFile` (other kind, id, nonce or wrapped key damaged, stamp cleared) and 3-byte XOR patches of the plaintext header region, then `LockedVault::parse` and `unlock(password)`. On success: items equal the fixture's (payloads of the vault's version), `serialize` re-parses and re-unlocks, `serialized_len` equals `serialize().len()` (I-40) |
| `merge_pair` | two copies of `v5-twin-base.vault` (a format 5 file upgraded from format 4: derived value ids, history, a legacy stamp; real key, `unlock_with_key`, device ids from disjoint pools) and a script of up to 24 public mutations (insert, title, tags, set_field, add/remove field, delete, recover, remove_history_entry, attachment refs, merge) with per-side clocks that can run backwards; then 4 rounds of mutual `merge_from`: items equal (`encode_item_plain` and `modified_at`), a further round changes nothing, both sides serialize, re-unlock and have `serialized_len` and `serialized_len_with(&[], now)` equal to `serialize().len()`. The tie-tolerant law of `tests/merge_props.rs` (2N rounds), used for every script (I-40). Both sides are at format 5 in every run (asserted; the upgrade step inside the target was removed 2026-12-22 with the base change): `a <- b` and `b <- a` hold equal items (payloads at the vault's version, ids included) and the result merged with either input again changes at most once |
| `inner_payload` | `format::decode_item_plain` and the version-aware `format::decode_manifest_for` at `FORMAT_VERSION` (5), the one version they know, and under the label 4, which both must refuse with `UnsupportedVersion(4)`; a decoded manifest must carry `record_hash` in every entry, and must decode to the same entries after `encode_manifest_entries`; input is the bare plaintext CBOR |
| `import_1pux`   | `import_1pux(bytes)` on the raw zip                                     |
| `import_1pux_json` | the input is the JSON itself: wrapped as `export.data` of a well-formed in-memory zip, then `import_1pux`; reaches the typed JSON reader, which raw-zip mutations rarely do (security review 2026-12-04 I-36) |
| `import_csv`    | `import_csv(bytes, CsvMapping::default())`, as the app and CLI call it  |
| `totp_uri`      | `Totp::parse_uri` on UTF-8 input, then `code(1_700_000_000)` when it parses |
| `attachment_blob` | `attachment::open` under a fixed reference (`fuzz_targets/common/attachment.rs`: fixed vault id, attachment id, key, nonces; size from the blob length) |
| `export_csv_roundtrip` | items built from the input, `export_csv`, then `import_csv`, which must succeed with one item per live item (replaces an `item_decode` target: `inner_payload` already covers the item decoder) |

2026-12-23: exception to "keep every existing check" (removal of formats 1 to 4, package 5c). Owner, 2026-12-22: "We don't need to support old format nor keep legacy code. App will just say previous version is not supported."
The targets keep every oracle that concerns format 5 and lose their legs below 5: `vault_parse` takes its keys from `v5-basic` and `v5-from-v4-basic` (was `v2-basic`, `v4-basic`); `vault_unlock_key` patches `v5-meta`, `v5-from-v4-basic` and `v5-history` (was `v3-basic`, `v4-basic`, `v5-history`); `vault_unlock_password` runs on six format 5 fixtures (was six version 1 and 2 fixtures) and drops its one oracle below 3 (a never-stamped header keeps only `password` slots); `inner_payload` decodes from version 5 only; `src/bin/seed.rs` builds the `dup-*` seeds from `v5-basic` and no seed from a fixture below 5. `merge_pair` was moved to 5 on 2026-12-22.

2026-12-23, package 7a (`MIN_FORMAT_VERSION` = 5: versions 1 to 4 are refused at parse): `vault_parse` gained the oracle `label_rule`: for every input with the magic and the whole ten-byte prefix, a label other than 5 is `UnsupportedVersion` with that label and nothing else, and what parses is labelled 5. The seeds still held the fixtures of formats 1 to 4, as refused inputs, until package 12c; no other target's oracle depended on an older file opening.

2026-12-23, package 12c: the 17 fixtures of formats 1 to 4 were deleted, with their copies in `seeds/vault_parse/` (`v1-*` to `v4-*`). Every vault seed is now at 5; `label_rule` can still meet the labels 1 to 4 through mutations of the prefix bytes, and `src/bin/seed.rs` no longer skips a fixture by its label.

Not fuzzed: QR decoding in `vault-macos`. It needs ImageIO on the main thread and a GUI
session, which a libFuzzer process does not have.

## Seed, then run

The corpus is gitignored and rebuilt by `seed.sh` from the committed fixtures
(`crates/vault-core/tests/fixtures`) and the committed `seeds/` folder: vault fixtures are
copied, and `src/bin/seed.rs` decrypts the format 5 vaults into `inner_payload` seeds (each item plaintext at 5, the same item with placeholder ids, and the manifest plaintext rebuilt from its stored records, entries carrying the real `record_hash`; every fixture is at 5 since 2026-12-23) and builds sample
archives for `import_1pux`.

`seeds/<target>/` holds the committed seeds of `vault_parse` (a copy of every `tests/fixtures/*.vault`, all at format 5 since 2026-12-23, made by `seed.sh`, and eight `dup-*.vault` files written by `src/bin/seed.rs` from `v5-basic.vault` (from `v3-basic.vault` until 2026-12-23), each repeating one known key: header `vault_id`, `kdf.alg`, a slot's `id`, an item record's `t` and `id`, the manifest record's `t`; three spell the key as an indefinite-length text), `vault_unlock_key` (an empty patch list and a one-byte patch), `import_csv` (a three-row CSV, stored as `.txt`
because the root `.gitignore` excludes `*.csv`), `totp_uri` (two otpauth URIs, one with
`period=60`), `attachment_blob` (one blob sealed under the fixed reference) and
`export_csv_roundtrip` (one minimal login item, three mixed items). `src/bin/seed.rs` regenerates
them byte-identically on every run (no diff when nothing changed), and `seed.sh` copies them into
the gitignored `corpus/<target>/`. Seed first:

```
./fuzz/seed.sh
```

Then run, from inside `fuzz/` or with `--fuzz-dir fuzz`:

```
cd fuzz
RUST_BACKTRACE=1 cargo +nightly fuzz run vault_parse   -- -max_len=65536 -max_total_time=90
RUST_BACKTRACE=1 cargo +nightly fuzz run vault_unlock_key -- -max_len=65536 -max_total_time=90
RUST_BACKTRACE=1 cargo +nightly fuzz run inner_payload -- -max_len=65536 -max_total_time=90
RUST_BACKTRACE=1 cargo +nightly fuzz run import_1pux   -- -max_total_time=120
RUST_BACKTRACE=1 cargo +nightly fuzz run import_csv            -- -max_total_time=120
RUST_BACKTRACE=1 cargo +nightly fuzz run totp_uri              -- -max_total_time=120
RUST_BACKTRACE=1 cargo +nightly fuzz run attachment_blob       -- -max_total_time=120
RUST_BACKTRACE=1 cargo +nightly fuzz run export_csv_roundtrip  -- -max_total_time=120
```

New interesting inputs land in `corpus/<target>/`, which is local only and never committed (it is
gitignored, and the fixture-derived seeds hold decrypted fixture plaintext); only `seeds/` is
committed. After a long run, shrink it:

```
cargo +nightly fuzz cmin <target>
```

then copy the named seeds back (`cmin` renames everything to content hashes):
`seeds/vault_parse/*.vault` into `corpus/vault_parse/`, and `seeds/<target>/*` into `corpus/<target>/` (or rerun `seed.sh`). The `inner_payload` and `import_1pux` seeds were generated once from the
fixtures (decrypted item / manifest plaintexts) and from
`tests/onepux.rs::sample()`.

## Reproduce and minimise a crash

Crashes, timeouts and OOMs are written to `artifacts/<target>/` (gitignored).

```
RUST_BACKTRACE=1 cargo +nightly fuzz run <target> artifacts/<target>/crash-<hash>
cargo +nightly fuzz tmin <target> artifacts/<target>/crash-<hash>
```

`tmin` writes `artifacts/<target>/minimized-from-<hash>`; turn the minimised input into a
regular `cargo test -p vault-core` regression test before fixing.
