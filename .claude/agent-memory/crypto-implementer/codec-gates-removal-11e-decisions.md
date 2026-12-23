---
name: codec-gates-removal-11e-decisions
description: 2026-12-23 package 11e of the removal of formats 1-4 (signature leftovers closed by 12b, see format-surface-12b-decisions) — every version gate of format.rs resolved to format 5 (header, digests, record hash, item payload, manifest); which signatures and Options stayed and why (pin files, vault-app), what a version other than 5 does per function, constants kept (RECORD_HASH_VERSION, VALUE_ID_VERSION), mutants E1-E12, results
metadata:
  type: project
---

Package 11e, after [[gates-removal-11d-decisions]]. `format.rs` holds the format 5 shapes
only. RULE OF THE PACKAGE: not one byte changes for a format 5 input or output; the pins
(`pins_v5_codec.rs`, `pins_v5_merge.rs`, `fixtures_v5.rs`, `common/v5_pins.rs`,
`unstamped_v5.rs`, `unknown_keys_v5.rs`), every fixture and the in-crate format 5 suites
are UNTOUCHED (empty diff) and pass.

**Signatures: nearly all stayed, because untouched files call them (do not re-derive):**
- The pin files call `record_hash(V5, ..)` and `item_record_digest(V5, ..)` into the
  `Option` fields of `ManifestEntry`, `manifest_record_digest(V5, ..)` and
  `header.digest()` with `.as_ref()` into `manifest_aad`'s `Option<&[u8; 32]>`
  parameters, and `.digest().unwrap()`. So `Header::digest`, the two digests,
  `record_hash`, `ManifestEntry.record_hash` and `manifest_aad` ALL keep their `Option`s.
  `vault.rs` needed no code edit (three comments, one doc link).
- `vault-app/src/state/touch_seal.rs` (not ours to edit) calls
  `record_hash(RECORD_HASH_VERSION, head, tail).expect(..)` as a plain SHA-256 for the
  Touch ID seal: `RECORD_HASH_VERSION` (= 4) must stay pub and `record_hash(4, ..)` must
  be `Some`. Never add a version check or debug_assert to `record_hash`.
- `vault-sync/src/backup.rs` calls `Header::from_bytes(&header, version)` after its own
  range check: the parameter stays.

**What a version other than `FORMAT_VERSION` does now (pinned by `tests/codec_only_5.rs`):**
- `Header::from_bytes`, `Header::from_value`, `decode_item_plain`, `decode_manifest_for`:
  `Err(UnsupportedVersion(v))` BEFORE the input is looked at (private `only_format_5`,
  compares `== FORMAT_VERSION`). `VaultFile::parse` goes through private
  `Header::from_bytes_bounded` -> `Header::read`, which have NO check of their own: a
  second check there would mask the prefix check (mutant S2 would become equivalent).
- `encode_item_plain_for(v, item)`: `debug_assert_eq!(v, FORMAT_VERSION)`; release writes
  the format 5 payload.
- `record_hash`, `item_record_digest`, `manifest_record_digest`: the version is not in
  their input and is now IGNORED (`_format_version`); they were listed by the orchestrator
  as "bound into bytes", which they are not.
- `Header::to_value/to_bytes/digest`, `VaultFile::to_bytes`: one shape whatever
  `header.format_version` holds, so a lowered label is a PURE relabel now (also with a
  `key_epoch`; before, a label below 4 dropped it) and both parsers refuse the result.
- `manifest_aad` unchanged: a `None` digest is not appended, so the 22- and 54-byte AADs
  of formats 1-2 stay reachable through the pub function; no caller passes `None`.
  Closing it needs a signature change the pin files forbid.

**Deleted:** `PLAINTEXT_BINDING_VERSION`, `KEY_EPOCH_VERSION`, `PRE_VALUE_ID`, pub
`encode_item_plain` (below-5 payload), pub `encode_manifest` / `decode_manifest` (pairs
form), `decode_manifest_shape`, `derived_field_ids`, `has_record_hash`, the v1.1 branch of
`Header::digest`, `FileLen.version`. None had a caller outside `format.rs` any more.

**Kept although listed:**
- `VALUE_ID_VERSION` (= 5, doc says "chooses nothing"): 12 in-crate format 5 suites import
  it `as V5` and were to stay untouched (the task's "must pass UNTOUCHED" list has no
  exception; rules 4/5 apply to "every other test"). Users switched to `FORMAT_VERSION`:
  `five.rs` (source), `tests/v5_codec.rs`, fuzz `inner_payload`, `merge_pair`, `seed.rs`.
  Deleting it is 12 one-line `use` edits in `src/vault/{fleet5,format5_tests,
  history_laws5_tests,import5_tests,laws5_tests,merge5_tests,merge_from5_tests,
  mutators5_tests,restore5_tests,write5_tests}.rs`, `merge/model5_tests.rs`,
  `lineage.rs` (tests), plus 9 doc links in `item.rs` and 1 in `vault.rs`. The final
  grep's only hits are nine `format_version >= V5` in those suites (always true).
- `RECORD_HASH_VERSION`: vault-app (above).
- `Field::derived_id` (item.rs): no reader calls it; `tests/field_id.rs` holds the
  `v5-from-v1-*` fixtures' field ids against it. Doc reworded.
- `SlotKind::from_raw`: total inverse of `as_str`, nothing to do with versions.
- The error text `field: missing key "id" (format version 2)` is kept byte for byte.

**Tests:** deleted `format::tests::header_digest_known_answer` (the v1.1 digest). Edited
for old-shape rows: in-file `header_digest_v3_covers_the_whole_header`,
`key_epoch_is_a_header_key_from_version_4_only` (an explicit bad `key_epoch` must be put
into the map by hand: the writer drops an unknown entry of that name under EVERY label
now), `extras_digest_known_answers_and_version_gates`,
`record_hash_known_answer_and_version_gate`; `tests/binding_props.rs` (two tests);
test-side gates on the deleted constant in `tests/common/mod.rs`
(`file_with_record_keys`), `tests/record_keys_props.rs` (`bound`, dead branch of
`no_unbound_key_is_bound`), `tests/v3_binding.rs`. New `tests/codec_only_5.rs` (8 tests, 7 in a debug build).
Fuzz `inner_payload` gained the oracle "label 4 is `UnsupportedVersion(4)` on both
decoders, whatever the input".

**Proof technique worth repeating:** `fuzz/corpus/inner_payload/v5-*-item*` and
`*-manifest` are written by `seed.sh` from the encoder. Hash them BEFORE re-running
`seed.sh` (they are the previous build's output) and after: 106 files identical = a
direct old-encoder against new-encoder comparison on every v5 fixture.

**Mutants:** `mutants-11e.py` (no instrument left: every PRE5_GONE anchor is deleted
code, so one mode). M10, M11, M13, M15 re-anchored on the resolved code; new E1-E12
(key_epoch not written / not read, record hash without the nonce, history entry or
manifest entry of the old shape accepted, digest helpers on the old branch,
`only_format_5` refusing nothing, normalize not called on read, `removed_history_ids` not
written / not read, reserved names not reserved, stamp condition kept in `digest`).
Three lanes, one scratch copy and target dir each (`/tmp/rv5-11e/ws{1,2,3}`).

**Someone else was editing `specs/*.md` and `docs/format-5-design.md` unstaged while this
ran:** the patch must be taken with `git diff -- crates/vault-core fuzz`, never plain
`git diff`. A failed proptest leaves `tests/<name>.proptest-regressions` untracked:
delete it when the failure was an old-shape row.

**Results (final tree, 2026-12-23):** vault-core 767 passed / 5 skipped (baseline 761; one
test deleted, eight added of which seven run in a debug build: the eighth is the
release-only twin of the encoder's debug assertion, run once by hand with
`cargo test -p vault-core --release --test codec_only_5`, 7 passed), with `--features sync` 784,
workspace without app and macos 1548 / 7 skipped, ledger 577, clippy and fmt clean,
`cargo check -p vault-app --all-targets` and `cd fuzz && cargo +nightly check` clean. No
ledger file needed an edit. 37 mutants, all killed (weakest: E3 and E9 by one test each
in `tests/v5_codec.rs`, R4/M06/M07/M09/M10/M13/M15/N1 by two). Fuzz 120 s each, no crash:
inner_payload 154,452 runs, vault_parse 309,695, vault_unlock_key 53,556,
vault_unlock_password 12,845, merge_pair 2,653. Lines: source +334/-456, tests +369/-184,
fuzz +66/-52 (larger than the inventory's estimate: doc rewrites and one 110-line test).

**SUPERSEDED 2026-12-23 by [[format-surface-12b-decisions]]:** the three open points below were decided and built (both constants deleted, `record_hash` / `manifest_record_digest` / `Header::digest` plain, `manifest_aad` takes plain digests, the three `_format_version` parameters gone, `ManifestEntry.record_hash` non-optional, the "(format version 2)" text reworded). The "Signatures: nearly all stayed" and "Kept although listed" sections above describe the tree BEFORE 12b.

**Open after 11e (owner's call, none blocks):** delete `VALUE_ID_VERSION` (12 one-line
suite edits); stop vault-app using `record_hash(RECORD_HASH_VERSION, ..)` as a bare
SHA-256, after which the `Option` of `record_hash` and the constant can go; make
`manifest_aad` take plain digests (pin files call it with `Option`s, so they would need
one mechanical edit each).

Record at chat-scratch `f5-keep/pkg11e/`: `pkg11e.patch`, `tools/`, `out/` (statuses,
campaign logs, fuzz logs, seed hashes).
