---
name: pins-review-fixes-decisions
description: 2026-12-22 review of the format 5 pins — Goldens tracker (no env var turns a pin green, every row compared), GOLDEN split per test, dump widened with record/manifest keys, eight survivor pins P1-P8 + named-exemption + key-adoption + insert-gate pins, mutant to pin map, scratch campaign technique
metadata:
  type: project
---

Follow-up of [[pins-v5-codec-decisions]] and [[pins-v5-merge-decisions]], before the deletion of
formats 1-4 starts. Test code only.

**Golden mechanics (keep for every later pin file):**
- `Goldens` in `tests/common/v5_pins.rs`: `check(label, actual)` ALWAYS compares; `Drop` (when not
  already panicking) asserts no mismatch and that every table row was compared. `print=true` +
  `PINS_PRINT` prints table lines and defers mismatches to the end of the test (still fails).
  The old `golden()` (skipped under `PINS_PRINT`) is gone.
- `pins_v5_merge.rs`: `GOLDEN: &[(test_name, &[(label, value)])]`, one part per test, named after
  the `#[test] fn`; `goldens("name")`. Labels unique per part only (two parts both use "merge").
  `every_part_of_the_table_is_compared_by_its_test` checks via `include_str!` + 
  `assert_owned_by_a_test(source, test, call)` that the test exists, is `#[test]`, and calls it.
- `pins_v5_codec.rs`: `column("header"|"records"|"manifest"|"dump", ..)` trackers keyed by fixture
  name, `reencoded` and `reordered` (multi-record fixtures only) too; `print_the_table` is
  `#[ignore]` and prints unconditionally.
- Shown: a wrong literal under `PINS_PRINT=1` fails, an orphan row fails, a shortened pair list
  fails, a `.skip(1)` on the fixture loop fails.

**Dump:** `dump_hash_with(header, items, &OuterKeys)` appends record-level keys (id order, only
records that have some) and manifest keys ONLY when any exist (item part self-delimiting, so the
dump of a key-less vault is unchanged). `OuterKeys::of_vault` reads them back through
`serialize` + `VaultFile::parse` (no public accessor). Moved exactly 3 codec dump literals
(v5-from-v3-meta, v5-from-v4-meta, v5-meta), no merge literal (twins/history carry no keys).

**union_rule** (merge file) now also accepts an entry gone because a legacy stamp of the result
names its history-form id (UUIDv5(field id or item id, "h"||stamp_be64||value)).

**Scramble:** payloads with a legacy stamp get a second one (oldest-1) appended; that payload is
checked to be normal form itself, and the scramble must read back to IT (4 payloads).

**Mutant -> pin (all in files that survive the removal; verified in scratch, strict mode):**
M03 `record_level_keys_through_a_merge_and_a_restore_at_5` (v5-from-v4-meta resealed keys);
M05 mutators case "delete +302 then a stale copy"; M06
`a_derived_entry_without_a_field_marks_every_free_secret_field` (v5-history "Rotated login" holds
a NATIVE derived entry without field_id, no reseal needed); M07 + M09 `ties_and_legacy_...`
(third case "ordinary" at +308 resealed with `resealed_at`, restores both ways per case with
union_rule); M12 `unset_attribute_stamps_are_pinned_when_a_merge_restamps` (v5-from-v1-basic
"GitHub"); M15 v5_codec missing-id case; M17 `removed_fields_leave_their_entries_to_one_group_of_ten`;
M16 `an_insert_over_a_held_id_is_refused_at_5`; own N1 (`named` dropped in cap_markers)
`the_marker_cap_keeps_a_field_form_marker_the_other_side_still_needs`; own N2 (key line in
merge_from_5 deleted) `a_merge_takes_a_later_epoch_with_its_key` (base rotated via
`rotate_vault_key(PASSWORD)`; same salt so the KEK cache works).

Strict campaign 2026-12-22 (963 tests, 582 survive strict): all 17 killed; M02, M11, M13 only by
surviving tests outside the pin files (key_epoch, header_merge, icon, item_meta), M10 only by
v5_codec `the_payload_at_5...` (the scramble's second stamp does not see encoder order: the
decoder sorts). N2 is also killed by 9 surviving tests (header_merge, key_epoch, local_state_*).

**Observed, not changed (documented behaviour):** a restore whose backup holds our current
DERIVED value as an entry records that value a second time (restore has no "history already
holds it" guard, unlike merge `losers`); an `update` closure writing back a pre-deletion copy
brings the deleted value back as a fresh random-id entry (settle_write rule "any other is the
caller's").

**Technique:** scratch campaign in `/tmp/rv5pins-ci` (reviewer tools with paths rewritten,
`instrument.py` anchors still matched on 2026-12-22, extra mutants appended to the copy of
`mutants.py`); `tools/pins.sh M..` runs only the pin binaries per mutant (~1 min each). /tmp is
cleaned within days ([[scratch-work-is-lost-in-tmp]]): rebuild from the chat-scratch originals.
