---
name: pins-v5-merge-decisions
description: 2026-12-22 package 3 of 12 of the removal of formats 1-4 — tests/pins_v5_merge.rs (merge, restore, mutators, caps, clamps, field-form rule on the twins), shared tests/common/v5_pins.rs, KEK-cached unlock, resealed-payload technique, sensitivity results, merge_pair fuzz base now v5-twin-base
metadata:
  type: project
---

Package 3 of 12 (removal of formats 1-4; see [[pins-v5-codec-decisions]], [[upgraded-v5-fixtures-decisions]]).

**Files:** `tests/pins_v5_merge.rs` (10 tests, ~960 lines incl. a 90-line golden table) and
`tests/common/v5_pins.rs` = the package 2 helpers (keys via spec AADs, `Fx`, `Sink`/`rev_bytes`,
`Dump`, `dump_vault`) MOVED out of `pins_v5_codec.rs` unchanged but for `pub`, included by
`#[path = "common/v5_pins.rs"] mod v5_pins;` (NOT through `common/mod.rs`, which embeds
pre-5 fixtures). Goldens: one `GOLDEN: &[(label, value)]` table, `pin(label, actual)`,
`PINS_PRINT=1 ... -- --nocapture --test-threads=1` prints table lines.

**Techniques (keep):**
- `unlock_with_key`/`export_vault_key` need the `sync` feature: not available to vault-core
  integration tests. Use `unlock_with_kek(password slot id, Argon2 KEK)` with the KEK cached
  per KDF salt (a merged vault may carry the other input's header), then `set_device_id`.
- Random value ids masked in the dump by order of first appearance against a `known` set
  (revs of the inputs); every masked result computed twice and compared. `known` must be the
  INPUTS, never the result (else nothing is masked and the hash is random).
- `resealed(fx, index, plain)`: re-encrypt one record under the spec item AAD, renew its
  manifest `record_hash`, reseal the manifest: builds format 5 files the fixtures lack (a
  stamp tie between two derived values, a second legacy stamp, an entry under another
  stamp's history-form id) through the public read.

**Facts measured 2026-12-22:** base⊔A == A and base⊔B == B exactly (verbatim adoption);
A⊔B restamped +326, B's header (device tie), +302 stays deleted, A's value recorded under
its rev at +325; `v5-history`'s header beats every twin's; all 24 ordered triples of the
four files are associative; self-merge = identity. No refusal among the four (one key);
`v5-basic` refused `Malformed("vault_id mismatch")`. Restore: merging the BACKUP back
into a restored vault reports `updated` for each item whose value the restore changed
(the field's `prior` gains the backup's rev; the restore keeps none of the backup's revs);
merging the pre-restore vault changes nothing (spec guarantee holds).

**Sensitivity:** caught: marker union, restore marker union (lineage::settle_restore),
restore `deleted_at = t`, RULE 2026-12-19 off, replaced_at clamp off. First uncaught then
pinned by `ties_and_legacy_stamps_from_two_pasts_at_format_4`: field rev tie-break, attribute
bytes tie-break, legacy `removed_history` union. Not catchable at 5: the derived-id backstop
in `five::merge_items` (decoder at 5 requires `rev`, pinned in tests/v5_codec.rs). Item
`item_order` bytes flip is invisible on the tie case (both copies share device/extras/order).

**Coverage warning for later packages:** in-crate cap/rule tests (`write5_tests`,
`merge5_tests`, `history_laws5_tests`, ...) build content with `create_four` +
`upgrade_format`: they die with formats 1-4. `lineage.rs` unit tests are synthetic and
survive.

**Fuzz:** `merge_pair` base = `v5-twin-base.vault`, no `upgrade_format`, both sides always
at 5, `laws_at_5` asserts it; 7,333 runs / 120 s, no crash. `fuzz/README.md` row still
describes v4-basic (not edited). `seed.sh` copies every fixture into `fuzz/seeds/vault_parse/`
(new untracked v5 seed files appear after a run).
