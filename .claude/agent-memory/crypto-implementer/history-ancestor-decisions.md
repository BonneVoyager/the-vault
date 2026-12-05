---
name: history-ancestor-decisions
description: 2026-12-05 security scan finding 46, settled by owner decision the same day — merge records a conflict loser unless ancestry is shown (marker in window AND B1 seen set_field entry at d, or B2 d <= all eight attribute stamps); impossibility proof, both residual lists, dedupe order, removed-stamp loser skip, finding 46b pin, proptest laws and technique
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
   - B2: the dropped side has no entry for that field and `d` is not above any of the
     title, favorite, tags, icon stamps stored on both sides, all eight `Some`.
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
wrote the same field at the same stamp (identical entries); an `update`-path write at or
below all eight attribute stamps (both devices changed all four attributes at or after
it, or the field was created with a stamp below the insert stamp, or a restore lifted
every stamp).

**Two more changes in the same lines, both kept by the owner/coordinator:**
- the "already present by value" dedupe reads the union AFTER removed stamps and the cap
  (retain + normalize, then push losers, then normalize); on the raw union a second merge
  of the same peer recorded the loser after all (idempotence violation that predates the
  fix);
- a loser whose own `modified_at` is in the merged removed set is skipped instead of
  pushed and dropped afterwards, so another field losing the SAME value in that merge is
  not deduped against it (found by the no-loss law; outcome of the loser itself unchanged).

**Finding 46b (pre-existing, owner decision pending, NOT changed):** the losing side
deleted the entry its own losing `set_field` made, so the loser is recorded at that same
stamp and the marker removes it. Pinned red-to-green target:
`finding_46b_a_loser_pushed_onto_the_stamp_of_its_own_deleted_entry_is_dropped`. Related,
also unchanged: A changes a password and deletes the old entry, B only renames the field
later -> B's field wins whole, the old password is current again, the new one nowhere.

**Tests:** `tests/history_ancestor.rs` (22): resurrection both directions, third device,
chain, clear, PIN, B1, capped entry = value returns (intended), loss-side (rename in the
same save, later rename/section move, `update`-path loser with and without kind change,
three-device route both ways, restore-shaped item), two "accepted residual, 03 §5" pins,
the 46b pin. `tests/merge_props.rs`: `laws_hold_with_history_deletions`,
`an_older_copy_mints_no_history_entry` (exempt: history or removal stamps reached the cap),
`no_current_secret_value_is_lost` (wide strategy; fails on the round-1 rule within ~40
cases). All pass at 4000 cases.

**No-loss law as stated:** every value a field held as current while its kind was
password or pin is, on every device after N rounds, that field's current value or a
history entry's value. Exemptions: overwritten without a history entry, or held by the
field on some device while its kind kept none; a user removed a stamp under which the
value was recorded or the stamp the field carried while holding it (second half = 46b);
the item's history reached the cap; two devices wrote the field at the same stamp. The
scripts never change favorite/icon, delete items or remove fields.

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
