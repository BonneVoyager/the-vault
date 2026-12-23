---
name: delete-below5-tests-5a-decisions
description: 2026-12-23 package 5a of the removal of formats 1-4 — vault-core tests below 5 deleted/trimmed by behaviour (strict instrument), the GAP and KEEP-FOR-THE-FLIP lists, helpers kept, what src code no test reaches any more, the scratch technique
metadata:
  type: project
---

Package 5a (after [[committed-bases-4d-decisions]], [[pins-review-fixes-decisions]]). Test code
only. Counts: 1,023 -> 747 tests (sync 1,045 -> 764); 281 deleted (21 of them ignored
generators), ~70 trimmed, 6 files deleted whole (legacy_header, history, history_ancestor,
fixtures_v5_provenance, src/vault/upgrade_laws5_tests.rs, src/vault/merge/oracle.rs);
+336 / -16,063 in 54 files. merge_props.rs keeps laws 6 and 7 only (at 5).

**Readings settled:**
- A test that runs at 5 but uses a below-5 encoder/decoder as a TOOL (encode_item_plain,
  decode at version 1) is GAP ("needs a port"), not a trim: swapping the tool changes an
  assertion. 13 GAP: pre_v3_unknown_keys x4 (keys_equal_after_canonicalisation, an_unknown_key
  _that_does_not_read_back, an_accepted_file_survives_the_structural_writer, an_accepted_v3_file
  _survives...), forward_compat::malformed_field_kinds..., restore::other_key_on_a_backup...,
  roundtrip::canonical_cbor_item_plain + unknown_keys_survive_roundtrip, v4_binding
  check_collision x5 (m06, clock_ahead, n7, same_millisecond, u64_max_saturation).
- KEEP FOR THE FLIP (fail strict): v3_binding::prefix_downgrade_of_a_v5_file_opens_nothing,
  key_path_reports_the_same_tamper_kinds (sync); v4_binding::a_relabelled_file_opens_nothing_on
  _any_path (keeps v3/v4 rows, so common::v3_vault/v4_vault/relabel stay), no_single_bit_flip
  _of_a_v5_file... (sync). Flip-sensitive but passing: parser::unsupported_version,
  field_id::new_vaults_are_current... (MIN_FORMAT_VERSION == 1).
- Protected v5_codec.rs: 2 mixed tests still fail strict, left for whoever may edit it.
- Single-element loops after a row trim: clippy single_element_loop fires (tuples too);
  rewrite to `{ let PAT = ELEM; body }` so the body keeps its bytes.
- Strict-passing tests with rows below 5 of PURE version-gated fns were left (format.rs
  extras_digest/aad_layouts/file_len loops, binding_props record_hash): later packages.

**No remaining test reaches** (trace run): upgrade_format/enter_version, the frozen merge
(merge::merge_items, merge_live, ConflictLoser, HistoryIndex; cfg(test) WORK hook now
write-only), merged_item frozen branch, merge_from_5 side-below-5 + StaleKeyEpoch,
restore format_4_rules_only, encode_manifest/decode_manifest (pairs), field_canonical_bytes,
the below-5 branches of set_field/remove_history_entry(_by_rev)/clear_history/remove_field.
Reached only by FLIP/GAP/protected tests: parse/unlock/serialize below 5, item codec below
5 (Field::derived_id), settle_write below 5/forget_ids (v4_binding flip test).

**Technique:** scratch /tmp/rv5-5a (tools/run.sh nextest status parser, instrument-after.py =
original minus the create_four anchor, instrument-trace.py appends labels instead of
panicking, mutants.py restoring from /tmp/rv5-5a/src_instr, edit/rmfn.py, dead.py (needs a
sync build too: a sync-only helper looks dead without it), unloop.py). Campaign: all 17
mutants still killed in strict mode after the deletions.
