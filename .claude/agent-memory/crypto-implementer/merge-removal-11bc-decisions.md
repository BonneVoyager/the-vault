---
name: merge-removal-11bc-decisions
description: 2026-12-23 packages 11b + 11c of the removal of formats 1-4 — version branches of the live merge/restore and the format 4 merge deleted from vault-core; how each gate was resolved (keys always bound), where the cut between the two steps falls, what stayed and why (work hook, forget_ids, enter_version), doc rule, mutants M03b/M14b, results
metadata:
  type: project
---

Packages 11b (version branches in the live merge and restore) and 11c (the format 4 merge
they led to), after [[upgrade-removal-11a-decisions]]. Source only: NO test, fixture, ledger
check or fuzz target was edited, deleted or rebased (packages 4b/5a/5c had already moved
every user of the pub `merge::merge_items` onto `merged_item` / `merge_from`).

**How each gate resolves at 5 (every vault in memory is at 5; do not re-derive):**
- `peer_keys_bound`, `backup_keys_bound`, `our_keys_bound` (`>= PLAINTEXT_BINDING_VERSION`)
  are TRUE: record-level keys of the peer / backup are always input. `take_keys` in the
  restore is `same_key` alone. Resolving them to false is the mutant M03 / M14 class.
- `entering(version, item)` was `Cow::Borrowed`: the item as held, no clone, no id change.
- `ours_at != peer_at` (the `StaleKeyEpoch` refusal) and `ours_at < 5 && !adopt` are false.
  NO refusal exists between two format 5 vaults at equal epochs on two keys: the header
  tuple decides (later stamp). Owner decision 3 of the inventory: do not add one.
- `restored_item` returned `(item, written)`; at 5 `written == t` always
  (`lineage::settle_restore` records at `t`), so it returns the item and the report takes `t`.
- `settle_write` lost its `version` parameter (three call sites in `vault.rs`, and the
  `let version` of `update`, which had no other use).

**The cut between the two diffs:** the frozen BODY of `merge_from` (below the dispatch
`if`) goes in step 1: with the dispatch gone it is unreachable code, which `-D warnings`
refuses. Step 2 is the pub item merge and what only it used. After step 1 alone the tree
is warning-free because pub `merge_items` kept `merge_live`, `item_winner` and the rest
alive.

**Deleted by step 2 (merge.rs):** pub `merge_items`, `ours_wins_metadata`,
`metadata_order`, `item_winner` (the parent's; `five::item_winner` is the live one),
`merge_live`, `ConflictLoser` + `loser_is_ancestor`, `HistoryIndex`, `FreeStamps`,
`AttrPick`, `pick_attr`, `cap_field_tombstones`, `cap_attachment_tombstones`,
`cap_tombstones`; and `format::field_canonical_bytes` (its last caller was the frozen
field tie-break; dead_code forces it).

**Kept although named for deletion (state after 11d: see [[gates-removal-11d-decisions]]; `forget_ids`,
`enter_version`, `drop_unbound_plaintext_keys` and the by-stamp branch of `set_field` are gone):**
- `FieldIndex`: `five::merge_live` builds two per merge.
- The `work` hook and `WORK`: `FieldIndex` calls `work` three times, and the helpers that
  stay were to stay byte for byte. Nothing has READ the counter since package 5a deleted
  the finding 39 step-count test, so it counts for nobody. Removing it means editing
  `FieldIndex`: left for the next package, reported.
- `lineage::forget_ids`, `enter_version`, `drop_unbound_plaintext_keys`: one caller chain
  left, `commit_rotation` (11d). `lineage::has_no_ids`: the serialize assertion and
  `import5_tests`.
- `merge::normalize_history` (the stamp-keyed one): `import.rs` and the by-stamp branch of
  `set_field` (11d). `normalize_removed_history`: `lineage::normalize`, writers.
- `format::encode_item_plain` (pub, the below-5 payload): no caller in `src/` any more,
  only tests, ledger and fuzz; codec package.
- `peer_header_wins` still ranks `format_version` first (always equal). Not touched: mutant
  M02 is "key_epoch dropped while removing format_version".

**Doc rule (as in 11a, extended):** a doc comment of a KEPT item is edited only where it
would link to a deleted item or state a deleted branch as current behaviour of the function
it documents (`merge_from`, `merge_from_5`, `merged_item`, `restore_content_from`, the two
module docs, `enter_version`, `enter_format_5`, `encode_item_plain`). New links to private
items from public docs are written as code spans (rustdoc: 19 "links to private item"
warnings, 21 before, none unresolved). The doc of `ids_eq` still speaks of the frozen
merge: a kept helper, left byte for byte. The module doc of `five.rs` still describes its
rules as differences from 03 §5 "as that merge implemented it"; the baseline text is the
`merge.rs` module doc, now reworded to the format 5 tie-breaks.

**Public API:** `vault_core::merge::merge_items` gone; `VaultError::StaleKeyEpoch` gone.
No workspace crate, ledger check, fuzz target or script named either.

**Mutants:** the targets of M03 and M14 are deleted. Replacements on the resolved code:
M03b (`five.rs`: the peer's `record_extras` never taken, both sites) and M14b
(`restore.rs`: `take_keys = false`), appended to `mutants.py`. Instruments:
`instrument-11b.py` (anchors of `settle_write`, the three in `five.rs`, the dispatch and
`restore.rs` dropped), `instrument-11c.py` (also the `pub fn merge_items` anchor).

**Technique:** two snapshots of `crates/vault-core` (`pre`, `step1`) taken with rsync make
the second diff (`diff -ruN step1 step2`); the first is `git diff` at the end of step 1
(everything else was staged). The scratch workspace was put at the PATH of the last
campaign (`/tmp/rv5-11a/ws`, target `/tmp/rv5-5a/target`) so cargo overwrote the same
units: the disk had 11 GB free. A mutant run took about 3.5 minutes with other builds
going.

**Results 2026-12-23:** vault-core 755 passed / 5 skipped, with `sync` 772 / 5 (the counts
of 11a: no test added or removed); workspace without app and macos 1536 / 7; ledger 577.
Source lines: step 1 +97 / -570, step 2 +32 / -807; tests 0 / 0 in both. Strict mode: zero
failures on the unmutated tree after each step. Mutants, same result after each step and
none killed by the instrument's panic: S1 9, S2 9 (full mode); M01 7, M02 6, M03b 11,
M05 4, M06 2, M07 2, M09 2, M10 2, M11 8, M12 4, M13 2, M14b 2, M15 2, M16 12 / 11,
M17 2 / 3, N1 2, N2 13; M03 and M14 no longer apply (targets deleted). M16 and M17 differ
by one between the two runs: a `laws5_tests` proptest that kills them on some seeds only;
the deterministic kills are the same. Fuzz 120 s each, no crash: merge_pair 5,166,
vault_unlock_key 128,070; `seed.sh` left no diff.

**Trap met:** the ledger's `keys::k09_wrong_password_timing_coarse` compares two wall-clock
times with a ratio limit of 1.5 and FAILS when the ledger runs beside a mutant campaign
(0.046 s against 0.026 s). It passed alone five times and in the two ledger runs made on a
quiet machine. Do not run the ledger for the record while a campaign is building.

**A first, weaker M03b** (without `keys_from_ours = true`) was killed by 4 tests only: with
the winner still computed, a winning peer's keys were still taken at the end of the loop.
The full form mirrors the old M03 and is killed by the same 11.

Record at chat-scratch `f5-keep/pkg11bc/`: `step1.patch`, `step2.patch`, `step1+2.patch`,
tools, statuses of both campaigns, fuzz log tails, the three ledger summaries.
