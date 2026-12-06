---
name: serialized-len-decisions
description: 2026-12-06 UnlockedVault::serialized_len / serialized_len_with(extra, now) (scan 2026-12-05 finding 13) and the one-pass v1 field-id derivation (finding 37); how the length stays in step with serialize, the `now` rule, test conventions and measured facts
metadata:
  type: project
---

Settled 2026-12-06. No format change, no fixture, no `FORMAT_VERSION` change. Not yet in
specs/02 (I was told not to touch specs; reported to the orchestrator).

**API (vault.rs):**
- `pub fn serialized_len(&self) -> usize` = exactly `serialize().len()`, no key, no seal, no
  hash, no file built.
- `pub fn serialized_len_with(&self, extra: &[Item], now: Millis) -> Result<usize, VaultError>`
  = exactly the length after `try_insert(item, now)` of each, in order, or the first
  `try_insert` error. Exact for ANY `extra`: an id already stored or earlier in the list is
  measured as the replacement `try_insert` makes (floor past the replaced stamp, replaced
  record's plaintext extras dropped). Never an upper bound.
- **Why `now` is a parameter:** stamps below 2^32 encode in 5 bytes or fewer, above in 9. For any `now >=
  1 << 32` the result is the same number (proved from `prepare_insert`: every stamp it
  writes is `>= now`; tested), so the app need not use the insert's own millisecond.

**How it stays in step with `serialize` (shared path, not a parallel computation):**
- `prepare_insert(&mut Item, replaced: Option<Millis>, now, device_id)` is the body of
  `try_insert`; `serialized_len_with` runs it on a clone of each extra item (one at a time).
- `format::FileLen { new(&Header), item(id, modified_at, &extras, plain_len), finish(&manifest_extras) }`
  uses the writer's own builders: `Header::to_bytes`, `item_record_value` /
  `manifest_record_value` (the bodies of the two `to_value`s, encoded with an EMPTY `ct`),
  `manifest_entry_value` (body of `encode_manifest_entries`), and the predicates
  `has_record_hash` / `has_item_record_digest` that `record_hash` / `item_record_digest`
  now call. `format::encode_item_plain(item).len()` gives each plaintext length
  (Zeroizing buffer; same un-wiped `ciborium::Value` tree limit as serialize).
- Stated a second time, only there: ct = plain + `TAG_LEN`; byte string = `head_len(n) + n`;
  array = `head_len(count)` + elements; digests 32 bytes. `pub(crate) const fn head_len(u64)`.
- `serialize` ends with `debug_assert_eq!(bytes.len(), self.serialized_len())`: every
  serialize of every test in every crate checks it. Measured cost: restore.rs 2.9 s -> 3.3 s,
  nothing visible elsewhere. A new record key, entry element or header key needs no change
  in `FileLen`; a new *sealed* thing or a non-32-byte digest does.

**Finding 37:** `fields_from_value` -> `derived_field_ids(&[(Field, bool)], item_id)`: one
`HashMap<&str, usize>` running count per name (explicit ids count too), names borrowed,
no map at all when every field has an id (every v2+ item). Ids byte-identical.

**Tests:** `tests/serialized_len.rs` (9 run + 1 ignored), `format::tests::{head_len_is_the_head_the_encoder_writes,
file_len_is_the_length_of_the_file_across_every_head}`, `field_id.rs::{a_wide_version_1_item_gets_the_ids_the_prefix_count_gave,
every_version_1_fixture_keeps_its_field_ids}` (oracle `ids_by_prefix_count` kept in the test).
- Proptest persistence: `FileFailurePersistence::Direct(concat!(env!("CARGO_MANIFEST_DIR"),
  "/tests/serialized_len.proptest-regressions"))`; verified by a deliberate mutation: seed
  written when run from the workspace root, replayed (`successes: 0`) from root and crate
  dir. No regressions file is committed (none exists while the tests pass).
- The 65,535/65,536 ITEM boundary end to end is `#[ignore]` (21 s debug; ran green); the
  same two array heads run always in the format.rs unit test with ciphertexts that are only
  lengths (`VaultFile::to_bytes` as reference, ~3.5 s).

**Measured facts worth keeping:**
- 16 `.vault` fixtures (the 17th directory entry is `v1-attach.vault.attachments/`).
- Only `v4-meta` keeps an opaque slot after unlock (v1-forward's is dropped: unstamped pre-3).
- Manifest ct passes 65,536 bytes at 1,075 items in v4 (61-byte entries), 2,427 in v1/v2
  and v3 without record keys (27-byte entries).
- The smallest live item (one empty field) seals to 253 bytes only at a clock of 0; at a
  real clock every item ciphertext is above 256, so the 255/256 ct head needs `now = 0`.
- Mutation checks that the tests caught: body head off by one, fixed 3-byte ct head, record
  extras kept on replacement, floor ignoring an earlier copy in the list, unstamped header
  measured, explicit ids not counted in the v1 ordinal.

**How to apply:** change `try_insert`'s rules only inside `prepare_insert`; build record or
entry shapes only through the `*_value` functions; after mutation runs remove
`tests/serialized_len.proptest-regressions` (see the process gotcha in [[v4-format-decisions]]).
Never run `cargo fmt -p vault-core` or `rustfmt src/vault.rs` while another agent edits
`vault/merge.rs` (it formats child modules): `cargo fmt -- --check` first, then `rustfmt`
on the files that are yours.
