---
name: history-ancestor-decisions
description: 2026-12-05/06 security scan finding 46, owner-settled — merge records a conflict loser unless ancestry is shown (marker in window AND B1 seen set_field entry at d, or B2 d <= all eight attribute stamps with created_at and no id-less entry at d); impossibility proof, residual lists, per-field loser dedupe, 46b pins, same-stamp tie instability (pre-existing), no-loss law, proptest persistence and lessons
metadata:
  type: project
---

Fix for security scan 2026-12-05 finding 46 (a deleted history value came back as a merge
"conflict loser" from a stale copy) in `crates/vault-core/src/vault/merge.rs`
(`ConflictLoser::loser_is_ancestor`, called from `merge_live`). No format change, markers
keep holding stamps only. See [[history-tombstone-decisions]],
[[symmetric-restamp-decisions]], [[merge-law-analysis]].

**Rule (owner decision 2026-12-05, "candidate B": record unless ancestry is shown).** For a
password/pin field both sides hold with different values, `d = dropped.modified_at`,
`k = kept.modified_at`, the dropped value is NOT recorded only when both hold:
1. the side that supplied the KEPT field (picked per field, not the item winner) carries a
   `removed_history` stamp `s`, `d < s <= k`, still in the merged (capped) set;
2. ancestry is shown, one of
   - B1: the dropped side's newest history entry for that `field_id` is stamped exactly `d`
     and the kept side holds that entry (same `field_id`, value, stamp);
   - B2: the dropped side has no entry for that field, nor an entry WITHOUT `field_id`
     stamped exactly `d` (a version 1 `set_field` record), both sides carry `created_at`,
     and `d` is not above any of the title, favorite, tags, icon stamps stored on both
     sides, all eight `Some`. (The two extra conditions are from the security review of
     2026-12-06: a legacy item gets its attribute stamps pinned at the item's stamp on its
     first later mutation, `restamp` in vault.rs, above every field written until then;
     such an item has no `created_at`.)
Everything else is recorded as on HEAD.

**Why (do not "simplify" back):**
- Round 1 was the opposite default (suppress unless a concurrent edit is shown) and was
  sent back by the security review: it silently lost genuine losers reachable from the
  app's editor (password change + rename in one save puts the entry at `d-1`; a kind+value
  change goes through `update` and leaves no entry; a learnt marker of another field
  becomes "the kept side's own" after one merge). Owner: rather a deleted value returns
  than the only copy of a password is lost.
- Impossibility (airtight): "B wrote the field through `update`, that reached A, A then
  `set_field` + deleted the entry" and "A `set_field` + deleted the entry while B
  concurrently wrote through `update`" leave byte-identical items on both devices. No rule
  over stored data serves both; only copies carrying evidence can be told apart.
- B2 works because `insert` pins the four attribute stamps at the insert stamp and every
  later field write is stamped above its previous stamp. `created_at` cannot serve
  (imports carry the source's date). A kept-side history entry newer than `d` proves
  nothing (the winner's own `set_field` always leaves one).
- B1 requires the same `field_id` on the kept side's entry (narrower than the wording the
  owner approved, safe direction: a same-value same-stamp entry of another field is no
  proof).

**Deleted value still returns:** stale copy written through `update` after creation
(rename, section, icon, kind, value without `set_field`, field added later); kept side no
longer holds the B1 entry (history cap, or only an id-less v1 copy); an attribute stamp
missing (pre per-attribute-stamp item); no kept-side marker survives in the window; the
peer recorded the value itself under its own stamp.
**Genuine loser still lost** (each needs a kept-side marker in the window): two devices
wrote the same field at the same stamp (identical entries); an `update`-path write (no
entry of its own) at a stamp not above any of the eight attribute stamps, HOWEVER those
got there: both devices changed all four attributes at or after it; they were merged in
from another device that changed all four (the write can come later in real time from a
clock that is behind: reachable with two devices, one compound attribute save and clock
skew); a restore lifted every stamp; an item with `created_at` but from before
per-attribute stamps (pinned late); a field created below the insert stamp. Each route is
pinned by an `accepted_residual_*` test.

**Two more changes in the same lines, both kept by the owner/coordinator:**
- the "already present by value" dedupe reads the union AFTER removed stamps and the cap
  (retain + normalize, then push losers, then normalize); on the raw union a second merge
  of the same peer recorded the loser after all (idempotence violation that predates the
  fix);
- a loser whose own `modified_at` is in the merged removed set is skipped instead of
  pushed and dropped afterwards, so another field losing the SAME value in that merge is
  not deduped against it (found by the no-loss law; outcome of the loser itself unchanged).

- (2026-12-06) "already recorded" is PER FIELD: only an entry with the same `field_id`,
  or one without `field_id`, dedupes a loser. By value alone, a second field losing the
  same value was deduped against the first field's loser entry, and a 46b marker arriving
  in a LATER merge removed that entry and with it the only record (found by the security
  reviewer's 4000-case run of the no-loss law; c2e9aaa~1 lost it in both merge orders).

**Same-stamp tie instability (pre-existing, found 2026-12-06, separate finding, NOT
changed):** a same-stamp tie between two copies of a field (or attribute) is broken by the
owning items' `device_id`, then canonical bytes; the merged item takes the item winner's
`device_id`, so a second merge of the SAME peer can find the ids equal, fall to the bytes
and pick the other copy: `merge_from` changes the record again (settles at the third).
Ties are systematic: two devices whose clocks are behind a field's stamp both write it at
`stamp + 1`. Pinned: `history_ancestor.rs`
`pre_existing_same_stamp_tie_lets_a_second_merge_of_the_same_peer_change_the_field`. The
older laws in merge_props (`merge_is_idempotent` etc.) can in principle hit it too; my
history laws skip laws 1 to 3 for a script that holds such a tie (`Secrets::run`).

**Finding 46b (pre-existing, owner decision pending, NOT changed):** the losing side
deleted the entry its own losing `set_field` made, so the loser is recorded at that same
stamp and the marker removes it. Pinned red-to-green target:
`finding_46b_a_loser_pushed_onto_the_stamp_of_its_own_deleted_entry_is_dropped`. Related,
also unchanged: A changes a password and deletes the old entry, B only renames the field
later -> B's field wins whole, the old password is current again, the new one nowhere.

**Tests:** `tests/history_ancestor.rs` (29): resurrection both directions, third device,
chain, clear, PIN, B1, capped entry = value returns (intended), loss-side (rename in the
same save, later rename/section move, `update`-path loser, three-device route, restore
shape, version 1 entry at `d`, item without `created_at`, two fields losing the same
value), four `accepted_residual_*` pins, two `finding_46b_*` pins (own deleted entry; a
later rename reverts the password), the same-stamp tie pin. `tests/merge_props.rs` (18):
`laws_hold_with_history_deletions`, `an_older_copy_mints_no_history_entry`,
`no_current_secret_value_is_lost` over `wide_steps` (rename, section, kind, second
password, PIN, title/favorite/tags/icon singly and all four in one save, delete, recover),
two `replay_*` tests of the reviewer's seed. All pass at 4000 and soaked at 16000.

**No-loss law as stated:** every value a field held as current while its kind was
password or pin is, on every device after N rounds, that field's current value or a
history entry's value. Exemptions: (1) overwritten without a history entry, or held by
the field on some device while its kind kept none; (2) a user removed a stamp under which
the value was recorded FOR THAT FIELD (or id-less), states inside the rounds included, or
the stamp the field carried while holding it (= 46b); (3) the item's history reached the
cap; (4) two devices wrote the field at the same stamp; (5) the value was written through
`update` and carried at a stamp not above any of the converged item's four attribute
stamps (the B2 residual; with exemption 5 switched off the law fails within ~200 cases,
so it does reach B2 losses); (6) the item was a tombstone on some device. No field
removals in the scripts.

## 2026-12-06 later: finding 46b fixed, rule as it stands now

**Rule (supersedes the list at the top where they differ).** A dropped copy (`d`, kept `k`)
is NOT recorded only when the kept side carries a `removed_history` stamp `s`,
`d < s <= k`, still in the merged set, AND one of: **B1** (dropped side's newest entry for
the field stamped exactly `d`, kept side holds it: same field id, value, stamp); **B3**
(kept side itself carries `d` in `removed_history`: it held the record of that write and
deleted it); **B2** (dropped side has no entry for the field, no id-less entry at `d`, no
marker of its own at `d` or between its oldest field's stamp and `d`; `created_at` on both;
`d` <= all eight attribute stamps). Otherwise the loser is recorded under the FIRST FREE
STAMP at or after `d`: not in the merged removed set, not used by another entry of the
merged history (`FreeStamps`, with jump compression so many losers at one stamp stay
linear); `u64::MAX` exhausted = not recorded. Item and field `modified_at` are untouched by
the bump (history stamps are not part of the item stamp invariant).

**Why B3 exists (found while implementing, not in the owner's wording):** before the fix a
loser was recorded AT `d` and any marker for `d` swallowed it. That accident was what kept
a value deleted for a user who deletes the old entry after EVERY change (second change:
the stale copy sits at a stamp whose entry is deleted on both sides, so B1 and B2 fail).
With the next-free-stamp rule alone the value returned at `d + 1`. B3 keeps it deleted;
`a_second_change_with_every_entry_deleted_stays_deleted` is red without it.

**Why B3 needs the window marker too:** a loser recorded one past a field's stamp and then
deleted leaves a marker at `prev + 1`, which is exactly the stamp the losing device's next
write gets when its clock has not advanced (`stamp(now, prev) = prev + 1`). Standalone B3
then read that marker as "seen" and lost the device's newest value.

**New accepted residual from the bump (B1):** the kept side's loser record
`(v_old, d_old + 1, F)` is IDENTICAL to the entry the losing device mints when it next
changes the field at `d_old + 1`. With a kept-side window marker B1 fires and the newest
value is lost. Needs a clock that did not advance (same millisecond or set backwards).
Pinned: `accepted_residual_a_loser_record_matches_the_losing_devices_next_write`. Twins at
the natural stamp (the pre-fix design) did not have this; recording BELOW `d` would avoid
it but breaks display order and the window logic. Reported to the coordinator.

**Tests whose expectations moved with the bump** (loser one past the stamp its own
`set_field` entry uses): `tests/merge.rs` (3), `tests/field_id.rs`
`history_carries_field_id_and_its_on_disk_shape`, `tests/history.rs` (a loser whose stamp
was removed is now recorded), `tests/history_ancestor.rs`. `vault.rs` `set_field` doc still
says a merge loser may share a stamp (another agent's file at the time; stale sentence).

**Law now:** exemption 2 lost its 46b half. Exemptions: (1) overwritten without an entry /
held while kind kept none; (2) user removed a stamp under which the value was recorded for
that field; (3) cap; (4) same-stamp tie, or the write's record duplicated an entry another
device already held; (5) B2's conditions held at a merge (mirrors the rule, read off the
two inputs); (6) a user removed the field's stamp on a device whose copy held ANOTHER
value (B3 residual; the holder removing its own entry is NOT exempt); (7) taken by a merge
with a tombstone. The law is per field (`holds`). Tied scripts assert "all equal and quiet
after 2N rounds".

**RULE FROZEN (security review + orchestrator on the owner's behalf, 2026-12-06):** shipped
as built ("variant (i)": loser bumped whenever its stamp is removed OR used; the B1 twin
residual is accepted and in 03 §5). No further clauses in the conflict-loser logic; later
work on it is tests and comments unless the owner reopens it. Every clause has a test that
goes red without it, including the "still in the merged set" filter
(`a_window_marker_the_merged_cap_drops_is_no_evidence_and_the_value_returns`; the oracle's
removal-stamp pool is wider than the cap so it sees the filter too) and the exact-stamp
half of the B2 guard (single-field block of
`a_deleted_entry_at_the_losers_stamp_is_no_proof_that_the_field_is_unwritten`). Law
exemption 6 is B3's condition read off the merge AND the removal having happened on a
device holding another value.

## Finding 39 (2026-12-06): indexed merge

`merge_live` builds `FieldIndex` (first field per id, like `Item::field_by_id`) for both
sides, a marker map, a surviving-id set, `HistoryIndex` per side (only when a field lost)
and `FreeStamps`; the two byte tie-breaks skip the encoder for member-equal copies
(`field_eq`; `item_eq` + `created_at` in `metadata_order`). Reference: the old scanning
merge lives in `src/vault/merge/oracle.rs` (`#[cfg(test)]`), with a proptest of random
item pairs (`indexed_merge_equals_the_reference`, default 512 cases, passes at 200 000), a
work-count test at 10 000 fields and four mutations it was checked against. A RULE change
goes into both merges; an optimisation into `merge_live` only. Release numbers per
direction, 10 000 fields: unchanged item through `merge_from` 153 ms -> 2.0 ms; one side
edited 102 ms -> 1.7 ms; all fields conflicting 187 ms -> 2.7 ms. Attachment loops are
still scans (not on the field path).

**Lessons from the 2026-12-06 failure (do not repeat):**
- A proptest seed appended by SOMEONE ELSE's run lands in the tracked
  `merge_props.proptest-regressions` and from then on fails deterministically for
  everyone; "passed 4000 for me" proves little. A failure with `successes: 0` and no new
  `cc` line is a replay of a line already in the file.
- The harness must observe states INSIDE the merge rounds (an entry can be recorded by one
  merge and removed by the next) and must not assert laws 1 to 3 under a same-stamp tie.
- Persistence is explicit now: `config()` in merge_props.rs uses
  `FileFailurePersistence::WithSource("proptest-regressions")` (same file as before; the
  default prints "failed to find lib.rs or main.rs" for an integration test and then
  falls back to that path, which reads as "not persisted" but is not) and
  `max_shrink_iters: 4096`. Proven from the workspace root and the crate directory.
- When a strategy changes, its pinned seeds stop meaning their inputs: replace them with
  hand-written `replay_*` tests through the same harness (`wide_law`) and delete the line.
- Other agents test the same working tree: do before/after comparisons in a copy OUTSIDE
  the repo (rsync without target/.git to the scratchpad, own `CARGO_TARGET_DIR`), never by
  swapping `merge.rs` in place.

**Technique:** "fails before" without git stash (forbidden for this agent): copy the file
to the scratchpad, `git show HEAD:<path> > <path>`, run, copy back. Back up
`merge_props.proptest-regressions` before running a law that may fail (proptest appends
seeds; drop the ones a harness bug produced, keep the two that fail on HEAD). New
strategies are SEPARATE functions so pinned seeds keep their meaning. rustfmt explodes
every variant of the `Op` enum if one new variant is over the struct-variant width or
carries a `///` comment: keep variants short (`type At = (u8, u8)`) and use `//`.

**How to apply:** any change to which entries a merge mints must keep both
`an_older_copy_mints_no_history_entry` and `no_current_secret_value_is_lost` green. If
history entries ever get a stable id, replace the stamp window and B1/B2 by the id.
