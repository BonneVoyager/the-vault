---
name: l58-l63-decisions
description: Security review 2026-12-11 package F3 — L-63 landed (history stamps out of the restore stamp); L-58 (conflict loser cut by the history cap) NOT landed, stopped for an owner decision: why the decided in-merge exemption cannot work, the measured stamp-floor rule that does, the narrowed no-loss law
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

## L-58, NOT landed: stopped for an owner decision

Owner decision was "the losers recorded in this merge are exempt from the truncation".
Implemented literally in a scratch copy and measured: **it does not hold.**
- The record keeps its old stamp, so only the merge that records it protects it. Losing
  device merges first, then the device that kept its field merges that result: that device
  still holds the entry the loser displaced, has no conflict of its own, sees the record
  as ordinary history and cuts it; the next merge cuts it on the first device too. Value
  lost on both, in one of the two ordinary sync orders.
- A second merge of the same peer file changes the record again (idempotence law fails),
  for the same reason.
- No rule over the stored data can tell "the peer deliberately displaced my entry" from
  "the peer never saw it"; item order as evidence breaks with three devices. So durable
  protection needs either a format marker or a record whose STAMP ranks it inside the cap.
  Both were outside the brief (no format change; the `at` rule is frozen).

**The rule that works without a format change (prototype, "stamp floor"):** when the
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

**How to apply:** do not land an in-merge exemption. If the owner allows the `at` rule to
move in the overflow case, re-implement the stamp-floor rule in `merge_live` AND
`merge/oracle.rs` (a rule change goes into both), flip
`open_l58_a_loser_written_before_ten_later_entries_is_cut_by_the_cap`
(`tests/history_ancestor.rs`), add the one-way orders and the second-merge check, and fix
the doc sentence in `loser_is_ancestor` that names L-58 as open.
