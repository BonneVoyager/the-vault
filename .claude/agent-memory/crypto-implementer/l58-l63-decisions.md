---
name: l58-l63-decisions
description: Security review 2026-12-11 — L-63 landed (history stamps out of the restore stamp); the L-58 stamp floor was built, REJECTED by the security review and REVERTED (merge and restore are back at c4cee1f); L-58 and the L-63 restore residual are stated limits in 03 §5, to be solved by format 5; why both format 4 fixes fail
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
replaced values fall to the cap (the L-58 class; "the L-63 restore residual", a stated
limit, the restore floor that closed it was reverted with L-58, see below).
Tests in `tests/restore.rs`: entry at MAX restores and the item stays editable, marker at
MAX restores, trash arm, free-stamp walk, every other stamp at MAX still refuses (both
sides). 4 of them fail on the commit before.

## L-58: the stamp floor was built, rejected and REVERTED (2026-12-11/12)

**State of the tree (verified 2026-12-15):** there is no `merge::record_losers`, no stamp
floor in `merge_live`, `merge/oracle.rs` or `restore::restored_item`, no `l58_*` tests, no
`cap_steps` law. A conflict loser is recorded at the first free stamp from its own
`modified_at` and the cap can cut it in the same merge. Pinned as open by
`tests/history_ancestor.rs::open_l58_a_loser_written_before_ten_later_entries_is_cut_by_the_cap`;
stated as a limit in 03 §5 and in the doc comment of `loser_is_ancestor`. An earlier
version of this file said the floor had landed; that was true of an uncommitted working
tree only.

**Two fixes inside format 4, both rejected. Do not try either again:**
- *Exempt this merge's losers from the cap* (first owner decision): measured not to hold.
  The exempt record keeps its old stamp, so only the merge that records it protects it;
  the next device that merges the result cuts it; a second merge of the same peer file
  changes the record again (idempotence fails). No rule over the stored data can tell "the
  peer deliberately displaced my entry" from "the peer never saw it".
- *Stamp floor* ("option A": record the loser at `max(d, stamp of the newest entry that
  makes room)`): rejected by the security review. Not idempotent past ten losers; the value
  is still lost with a third device; an old file opened without the current key evicts
  entries and restamps; a deleted value returns.

**Why:** a history entry has no identity in format 4; everything is inferred from stamps.
**How to apply:** L-58, the L-63 restore residual, finding 46/46b and the equal-stamp ties
are solved by format 5 only ([[format-5-decisions]]); the format 4 merge and restore are
FROZEN beside the new ones. A change to the format 4 history rules needs an explicit owner
decision first.

**Still true and worth keeping from the attempt:**
- the history union key is `(value, replaced_at)` without `field_id`, so equal entries of
  two fields collapse into one (P4 of the format 5 design);
- a law about "no value lost" has teeth only with a cap-heavy strategy (one item, mostly
  `set_field`, 20 to 70 steps); ties decide who falls off, so count rank, not greater
  stamps.
