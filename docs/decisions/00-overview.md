# Decisions — 00 Overview

History taken out of `specs/00-overview.md`. Format and rules: `README.md` in this folder.

## Threat model

- **2026-11-17** · owner decision · The weak-password threshold of the local audit was eased to under 36 bits (05 §2.1).
- **2026-11-19** · spec aligned to code · The threat model's figure for a weak item password was corrected to the 36 bits the code uses.

## Key decisions

- **2026-12-22** · owner decision ("We don't need to support old format nor keep legacy code") · This build reads format 5 only. A file labelled 1 to 4 is refused as a previous format version that is no longer supported and is never written over; nothing is upgraded. `bc31ec9` is the last build that reads and upgrades formats 1 to 4.

## Phase 1 — core + CLI

- **2026-10-31** · sync lab · `edit` and `sync` were added to the CLI as dev-tool commands, together with `VAULT_DEVICE_ID`.
- **2026-11-08** · 03 §5 · Concurrent CLI edits of one item from several processes are last-writer-wins per attribute; callers serialise them.
- **2026-11-19** · spec aligned to code · `sync` fails with "not converged" if any problem was reported.
- **2026-11-22** · Every mutating command except `sync` prints each sync error raised by its save to stderr as a one-line warning, without changing the exit code.
- **2026-11-26** · security review 2026-11-26 L-20, L-25 · `vault init --kdf-test-params` is hidden from `--help` and requires `VAULT_DEV_KDF=1`; opening a vault whose KDF is below the recommended floor prints a warning; `vault export` syncs its output to disk and removes a partial file on a failed write.
- **2026-12-07** · security scan 2026-12-05 finding 35; owner decision 2026-12-07; bug hunt 2026-12-07 N-3 · The `--set-env` rules of `edit`: a new field it names is a password field, a name a same-command `--add` declares is filled instead of doubled, a `--set` and a `--set-env` on one field are refused, a `--set-env` into a field that is not a password field warns after the save, a variable that is not valid UTF-8 is refused by name.
- **2026-12-07** · security scan 2026-12-05 finding 59 · `vault attach get` decrypts into a hidden private temp beside the target and names the file only after the whole attachment has authenticated; a later CLI write into that folder removes a temp left by a killed run once it is 10 minutes old.
- **2026-12-12** · `vault attach get` refuses an existing target (a dangling symlink included) before the attachment is opened, marks the published file as quarantined, syncs the folder after publishing, and on a volume without hard links creates the target exclusive and empty and fills it from the authenticated temp.
- **2026-12-23** · security review 2026-12-23 I-48 and M-13 · `sync` counts a conflicted package kept waiting for its blobs, and a key offer, as problems ("not converged"), each with its own line; the offer's line tells the two kinds of offer apart. A package kept waiting for blobs used to print nothing and exit 0.
- **2026-12-23** · orchestrator, quick win 2026-12-23 · Every command that opens an existing vault reads the file's format label before asking for the master password. A file labelled with another format version used to be refused only after the password was typed.
- **2026-12-24** · review of the 2026-12-23 fixes · A package reported waiting for its blobs and absorbed later in the same `sync` run is no problem: it converged. It used to print its waiting line and exit "not converged".
- **2026-12-24** · review of the 2026-12-23 fixes, second pass (WARNING-1) · `sync` is a fresh handle with one password unlock: copies behind copies the password cannot open are reported and the run exits "not converged"; they are reached once the copies in front are removed, or by the app. Stated, no code change: anyone who can plant those copies can delete the genuine one, and retrying in the run would only raise the number of copies needed.
- **undated** · security scan 2026-12-05 finding 71 · An item argument that parses as a full UUID is only ever an id; an id prefix that matches a deleted item's id is reported as deleted, or as ambiguous when a live item also matches.

## Testing roadmap

- **2026-10-30** · The roadmap was written down as future considerations, after two cross-device defects were found by an independent bug hunt and not by unit tests or reviews.
- **2026-11-01** · Item 2 done: property tests for the merge laws (`vault-core/tests/merge_props.rs`).
- **2026-11-01** · Item 6 done: `docs/spec-traceability.md`, 220 rules, 4 without a test. At the refresh of 2026-12-07: 464 rules, 7 without a test.
- **2026-11-19** · Item 3 done for the vault file format, the inner payload and the 1PUX importer (`vault_parse`, `inner_payload`, `import_1pux`).
- **2026-11-27** · security review 2026-11-26 I-12 · Fuzzing extended with `import_csv`, `totp_uri`, `attachment_blob` and `export_csv_roundtrip`; seeds committed under `fuzz/seeds/<target>/`.
- **2026-11-29** · The `import_kdbx` target went with KeePass import. The same day (security review 2026-11-28 I-23): `vault_parse` also asserts the re-parse and the fixpoint, `inner_payload` decodes under every supported version, and `vault_unlock_key` was added.
- **2026-12-11** · security review 2026-12-11 I-40 · `vault_unlock_password` and `merge_pair` added.
- **2026-12-23** · spec aligned to code · `import_1pux_json` added to the list of fuzz targets (it exists in `fuzz/fuzz_targets/` and in the command list of `CLAUDE.md`).
- **2026-12-23** · spec aligned to code · Item 2 restated for format 5. It had described the laws of the format 4 merge (content equal after one exchange with `modified_at` within 1 ms and fully equal after two, the "+1 bump" of 03 §5 being one-sided; idempotence; convergence of N devices within N rounds, N+1 when the `removed_fields` cap fires; stamps never decreasing; guarantee 9 including resurrection), whose property tests left `merge_props.rs` with the removal of formats 1 to 4. The laws of the format 5 merge are tested in-crate (`laws5_tests.rs`, `history_laws5_tests.rs`); `merge_props.rs` keeps the two-merge law and the header and key convergence.
