---
name: format-surface-12b-decisions
description: 2026-12-23 package 12b of the removal of formats 1-4 — the public surface of vault_core::format after the tidy (record_hash / digests / manifest_aad without version or Option, ManifestEntry.record_hash non-optional, VALUE_ID_VERSION + RECORD_HASH_VERSION deleted), how tests build a hashless manifest now, which tests lost an is_some assertion, mutants re-anchored, proofs used
metadata:
  type: project
---

Package 12b, after [[codec-gates-removal-11e-decisions]] (its three open questions were
answered by the owner and built here). RULE: not one byte changes; pin files get call-shape
edits only. Not built here: the 17 fixtures `v1-*`..`v4-*` and their tests, renames, specs.

**The surface now (do not re-derive, do not re-add a version or an `Option`):**
- `record_hash(nonce: &[u8; 24], ct: &[u8]) -> [u8; 32]` (the version was never in the bytes).
- `item_record_digest(extras) -> Option<[u8; 32]>`: the `Option` is a FORMAT fact (no
  element for a record without unknown keys), not a version rule. Used point-free in the
  unlock: `.and_then(format::item_record_digest)` (clippy wants that form).
- `manifest_record_digest(extras) -> [u8; 32]` (equal to `extras_digest`; kept as a name).
- `Header::digest(&self) -> [u8; 32]`.
- `manifest_aad(version, vault_id, count, &header_digest, &record_digest)`: always 86
  bytes; the 22- and 54-byte forms cannot be built.
- `ManifestEntry.record_hash: [u8; 32]`; `encode_manifest_entries` always writes it. Both
  conditions the owner set held: the decoder required it already, and the pin files needed
  only an argument dropped.
- Deleted: `VALUE_ID_VERSION` (12 in-crate suites now `use ..FORMAT_VERSION as V5`),
  `RECORD_HASH_VERSION`. `vault-app/src/state/touch_seal.rs` calls `record_hash(head, tail)`.
- Unchanged, version parameter kept (bound into bytes or guards the shape): `slot_aad`,
  `item_aad`, `manifest_aad`, `Header::from_bytes` / `from_value`, `decode_item_plain`,
  `decode_manifest_for`, `encode_item_plain_for`.
- A field without `id` is now `field: missing key "id"` (plain `m.required("id")`), the
  text every other required key gets; `tests/v5_codec.rs` follows.

**How a test builds a manifest the type cannot spell:** `common::reseal_entries_raw(bytes,
|entries: &mut Vec<Value>| ..)` (CBOR arrays, one per entry; `seal_manifest_payload`
underneath). In-file and in `codec_only_5.rs` a pair is raw CBOR. `reseal_entries` stays
for everything a `ManifestEntry` can hold.

**Assertions that became type facts and were removed or replaced (name them in a report):**
`digest().is_some()` in `tests/header_merge.rs`, `tests/v3_binding.rs`, `tests/fixtures.rs`
(two; the fixture loop now compares the digest with SHA-256 of the stored header bytes),
`codec_only_5.rs`; `record_hash.is_some() == (version >= 4)` in `tests/fixtures.rs` (now
one entry per record); fuzz `inner_payload` lost its `is_some` loop. Version loops over
`record_hash(v, ..)` / the digests collapsed to one row in `format::tests`,
`binding_props.rs`, `codec_only_5.rs`. `aad_layouts` lost its 22- and 54-byte rows.

**Doc corrections that are easy to get wrong again:** at format 5 the header digest covers
EVERY header, stamped or not; the stamp no longer "binds the header", it ranks it in the
header merge, and `merge_from` still never adopts an unstamped peer header (rule kept,
reason historical). Every unlock keeps the slots it finds. `removed_history` gets no new
stamp at 5 (deletions write `removed_history_ids`); held stamps still remove what they
removed. `rev` is `None` only on a caller-built field or entry no vault has taken.
Left as written: the `MAX_SLOTS` rationale in `format.rs` (history of the pre-3 unlock).

**Proofs:** per-test status list identical to the baseline (767, same names). Pin files:
`pins_v5_codec.rs` 3 hunks, `pins_v5_merge.rs` 2 lines, `fixtures_v5.rs` and
`common/v5_pins.rs` empty. rustfmt collapses a call that now fits one line: that IS the
call-shape edit, do not fight it. The before/after of every fixture is what
`pins_v5_codec::a_save_without_edits_changes_only_nonces_and_record_hashes` and the golden
columns do (18 files at 5); the 17 below 5 are refused in `version_range.rs`. Seed-hash
technique again: 106 `v5-*` files of `fuzz/corpus/inner_payload` identical before and
after `seed.sh`, 83 files of `fuzz/seeds` identical.

**Mutants:** `mutants-12b.py` = the 37 of 11e with R2, M15, E2, E4, E11 re-anchored (E4:
a pair is accepted under a zero hash; E11: an unstamped header's digest is all zeros;
neither can return `None` any more) plus P1-P4 (AAD without the record digest, digests
swapped, hash not written, manifest record digest of no keys). Scratch `/tmp/rv5-12b`.

**Results (final tree, 2026-12-23):** vault-core 767 passed / 5 skipped (no test added or
deleted), with `--features sync` 784, workspace without app and macos 1548 / 7 skipped,
`cargo test -p vault-app touch_seal` 26, ledger 577 (no ledger file edited: it has its own
`indep::` codec), clippy, fmt, deny, fuzz check clean; release twin of `codec_only_5` 7.
41 mutants, all killed (weakest again E3 and E9, one test each in `tests/v5_codec.rs`;
P1/P2 178 tests, P3 353, P4 36). Fuzz 60 s each, no crash: inner_payload 143,734 runs,
vault_parse 470,648, vault_unlock_key 88,721, merge_pair 4,133. Lines: +352/-420 over 31
files (core src +226/-307, core tests +119/-100, fuzz +5/-11, app +2/-2): over the
400-line rule of CLAUDE.md, about half of it the comment corrections; say so in the report.

**Spec lines that state what changed (orchestrator's to edit):** `specs/02-core-api.md`
line 179 (`format::VALUE_ID_VERSION`). `specs/01-vault-format.md` line 181 (manifest AAD,
86 bytes, entry shapes) already says what the code does now.

Record at chat-scratch `f5-keep/pkg12b/`: `pkg12b.patch`, `tools/`, `out/`.
