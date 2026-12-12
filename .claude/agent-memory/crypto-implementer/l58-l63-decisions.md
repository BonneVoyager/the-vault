---
name: l58-l63-decisions
description: Security review 2026-12-11 package F3 — L-63 (history stamps out of the restore stamp) and L-58 (conflict loser cut by the history cap) both landed; L-58 by the stamp-floor rule in merge::record_losers (owner decision after the in-merge exemption was measured not to hold), same floor for restore-made entries, narrowed no-loss law + cap_steps, deletion interplay, side effects
metadata:
  type: project
---

Package F3, 2026-12-11. See [[restore-decisions]], [[history-ancestor-decisions]],
[[history-tombstone-decisions]], [[merge-law-analysis]].

## L-63, landed (`src/vault/restore.rs`)

`newest_stamp` no longer counts history `replaced_at` or `removed_history`; they are out of
the restore stamp `t` altogether, not only out of the `StampExhausted` test.
**Why:** the merge never orders those stamps (history is a union on `(value, stamp)`,
removal is by equality, the ancestor rule reads markers against field stamps), so nothing
the restore writes has to be greater. Counting them made one `u64::MAX` history entry (a
pre-2026-12-06 import) or the marker its deletion leaves refuse every restore for good.
**What had to move with it** (each was silently relying on "t is past every history stamp"):
- the entries a restore adds walk to the first free stamp from `t` like `set_field` (skip
  `removed_history` and stamps of existing entries); at `u64::MAX` they share it, unless
  it is a removed stamp, then the value is not recorded;
- the "item the backup does not hold" arm uses the same function, so such an item is
  trashed at the clock's stamp and not at `u64::MAX` (unrecoverable there);
- `RestoreReport.stamp` is the greatest stamp WRITTEN (`restored_item` returns it), not
  `history.first()`; otherwise vault-sync's clock-ahead warning fires on every restore.
**Left as is:** a `u64::MAX` entry or marker holds one of the ten slots for ever (never
outranked, never purged by a cutoff). With ten entries stamped after `t` the restore's own
replaced values fall to the cap (the L-58 class). 02 line "newest stamp of that item" and
03 §4 still describe the old stamp (spec edits are the orchestrator's).
Tests in `tests/restore.rs`: entry at MAX restores and the item stays editable, marker at
MAX restores, trash arm, free-stamp walk, every other stamp at MAX still refuses (both
sides). 4 of them fail on the commit before.

## L-58, landed 2026-12-11 as the stamp floor (owner decision "option A")

The first owner decision was "the losers recorded in this merge are exempt from the
truncation". Implemented literally in a scratch copy and measured: **it does not hold**, and
the owner then allowed the `at` rule to move in the overflow case (clauses (i), (ii),
B1-B3 untouched).
- An exempt record keeps its old stamp, so only the merge that records it protects it.
  Losing device merges first, then the device that kept its field merges that result: it
  still holds the entry the loser displaced, has no conflict of its own, sees the record
  as ordinary history and cuts it; the next merge cuts it on the first device too.
- A second merge of the same peer file changes the record again (idempotence fails).
- No rule over the stored data can tell "the peer deliberately displaced my entry" from
  "the peer never saw it"; item order as evidence breaks with three devices. Durable
  protection needs a format marker or a record whose STAMP ranks it inside the cap.

**The rule as built (`merge::record_losers`, shared by `merge_live` and `merge/oracle.rs`; the oracle only keeps its own stamp walk):** when the
capped union has no room for this merge's losers, its oldest entries make room and each
loser is recorded at the first free stamp at or after `max(d, floor)`, `floor` = stamp of
the newest entry that makes room. Two details that are needed, both found by running it:
- a loser counted as "already recorded" through an entry that is itself among those making
  room must be recorded anew (fixpoint, at most cap steps); otherwise the next merge of
  the same peer records it and idempotence fails (A.3's rename schedule: the stale PIN
  value's only record is the oldest entry);
- on stamp exhaustion fall back to the frozen stamp from `d`.
After that the history is the plain newest-ten again, so every later merge on any device
keeps the record until ten newer entries exist. More than cap losers in one merge: the ten
greatest stamps stay (among lifted ones the later in field order).
Measured: both A.3 schedules in all three merge orders keep the value and a second merge
is quiet; whole vault-core suite green with no expectation moved; merge_props at 500 and
the value laws at 1000 twice.

**Law narrowing that goes with it** (exemption 3 of `no_current_secret_value_is_lost`):
per value, not per item: a record of the value stood, in one device's history before and
after a step or in the two inputs and the result of one merge, behind `HISTORY_CAP` or more
entries of the item in rank order (greater stamp, or equal stamp and smaller value; counting
greater stamps only is wrong, ties decide who falls off). `wide_steps` almost never fills a
history, so the law needs a cap-heavy strategy (one item, mostly `set_field`, 20 to 70
steps) to have teeth: with it the narrowed law fails on the unfixed merge within 1000 cases.
**By-product:** that strategy also found a pre-existing loss: the history union key is
`(value, replaced_at)` without `field_id`, so entries of two fields with the same value and
stamp collapse into one and the other field's record is gone. By the spec's wording; needs
its own law exemption.

**Restore uses the same floor** (`restored_item`): the union is capped first, the oldest
entries make room for the replaced values, the first new entry starts at
`max(t, floor)` and walks free stamps. Found by the review of L-63: with history stamps
out of `t`, ten entries stamped after `t` cut the restore's own record. No conflict with
L-63: item and field stamps stay `t`; only `RestoreReport.stamp` can now exceed `t` by
more than the entry count.

**Deletion of a lifted record.** Both devices synced: the marker (at the lifted stamp)
removes it everywhere, nothing returns. A copy that still holds the losing value as current
(the losing device's pre-merge file, a stale third copy) records it again on merge: the
existing "kept side no longer holds the B1 entry (history cap)" limit. A stamp is lifted
only when the entry B1 asks for (stamped `d`) is below the cap or makes room, so the lift
adds no new return path; whether the lifted stamp is before or after the kept stamp `k`
makes no difference (tested both).

**Side effect, reported to the coordinator:** a stale copy's old value whose record had
already fallen to the cap (a real ancestor the rule cannot prove) used to be pushed and cut
in the same merge, i.e. a no-op; it is now recorded and stays, taking the place of the
oldest entry, once per value. A.3's schedules record A's base PIN this way next to B's
password.

**Tests:** `tests/history_ancestor.rs` `l58_*` (2 schedules x 3 merge orders, guarantee 6
restamp = max + 1 and `updated`, saved files merged again are quiet; deletion interplay);
`tests/merge_props.rs` `no_current_secret_value_is_lost_when_the_history_is_full`
(`cap_steps`), exemption 3 per value (`Secrets::outrank`), exemption 8 (twins of two
fields); `tests/restore.rs` ten entries past the restore stamp. All four fail on c4cee1f.

**How to apply:** never replace the stamp by an exemption from the cap. Any change to which
entries a merge mints must keep the `l58_*` tests and both value laws green; a rule change
still goes through `record_losers` so both merges get it.
