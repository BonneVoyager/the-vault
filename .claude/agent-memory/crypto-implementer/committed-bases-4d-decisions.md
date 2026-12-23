---
name: committed-bases-4d-decisions
description: 2026-12-22 package 4d of the removal of formats 1-4 — v5-rich / v5-fleet committed as the bases of the in-crate format 5 tests, four()/five() identity trap, Fleet::at_five, siblings at 5, strict-mode numbers, scope boundary (spec line + seed.sh handed back)
metadata:
  type: project
---

Package 4d of the removal of formats 1-4 (after [[pins-review-fixes-decisions]]). Test code only.

**Files:** `tests/fixtures/v5-rich.vault` (sha256 9496b822...5034) = `write5_tests::BASE`
(`rich()` upgraded by device 0xD at 10,000); `v5-fleet.vault` (36c27c51...6078) = the fleet's
format 4 base upgraded by device 0xA0 (what `laws5_tests::upgraded(count)` and
`model5_tests::FIVE` built). Generator `format5_tests::regenerate_v5_rich_and_v5_fleet`
(in-crate: needs `create_four`; `std::fs` only inside that `#[ignore]` test, `write_new` refuses
an existing file). Provenance tests `v5_rich_is_the_built_base_upgraded_today`,
`v5_fleet_is_..._starts_as_before`, `the_siblings_at_5_start_where_their_originals_stood` all
in format5_tests (die with formats 1-4).

**Trap found (keep):** `four()` (RICH, per process) and `five()` were ONE vault (same vault id
and key, one build). Switching only BASE broke 3 tests (restore/merge of four() into five()).
Fix: `rich_as(&five)` builds rich() with the committed file's vault id, key, KDF+salt, slot
id/created_at and item/field uuids, so RICH stays the same vault; it also makes the provenance
byte-exact (items' payloads equal, header equal but for slot nonce + wrapped key).

**Fleets:** `Fleet::new` stays at 4 (mixed fleets = SUBJECT GONE tests need it);
`Fleet::at_five(count, skew)` opens v5-fleet (key read once by password); step 11 skips the
upgrade when already at 5 (it was a no-op; the strict instrument panics inside upgrade_format
even at 5).

**Siblings (`at_5_*`, 32):** laws5 4 proptests, history_laws5 7 (incl. the big proptest),
merge_from5 5, merge5 2 (frozen-merge result written out member by member, cross-checked once
against `merge::merge_items` on the same inputs), write5 6 (pre-upgrade records planted via
`as_pre_upgrade` = derived history-form revs), restore5 3 (incl. law 13 proptest moved here with
copied `current`/`traceable`, since upgrade_laws5 will be deleted whole), mutators5 1, probes5 1,
model5_tests 1, import5 2 (literals: save growth 2,084 + 21*14 = 2,378 bytes; export text).

**Strict mode:** 582/963 before -> 663/998 after; in-crate survivors per file in the report;
every in-crate strict failure is an original-with-sibling, SUBJECT GONE, or a provenance test.

**Scope boundary:** spec 01 §9 line and `fuzz/seed.sh` are outside crates/vault-core: handed back
to the parent with the exact text, not done. Scratch: /tmp/rv5-4d (instrument.py copy, run.sh
taking a ws name, before/after status files).
