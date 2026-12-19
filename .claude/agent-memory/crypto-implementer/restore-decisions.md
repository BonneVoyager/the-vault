---
name: restore-decisions
description: 2026-12-02 A1 "restore wins everywhere, by re-stamping" - UnlockedVault::restore_content_from(backup, RestoreSource, now) in src/vault/restore.rs; per-item restore stamp, key check via local_state_tag, other-key ref drop, re-sealed successors, per-state rules, what is lifted to t and what must NOT be (attachment added_at), format limits, RestoreReport counts, test technique (mutation list, traceable precondition); 2026-12-18 pointer to the format 5 rules
metadata:
  type: project
---

Owner decision 2026-12-02 (A1): a restore is a change made NOW. Final shape after the
security review of the same day:
`UnlockedVault::restore_content_from(&mut self, backup: &UnlockedVault, source:
RestoreSource, now: Millis) -> Result<RestoreReport, VaultError>` in
`crates/vault-core/src/vault/restore.rs`; `RestoreSource { SameKey, OtherKey }`;
`RestoreReport { restored, revived, trashed, unchanged, stamp }` (counts plus the greatest
stamp written, `now` if none). No format change, no merge change. See
[[symmetric-restamp-decisions]], [[recently-deleted-decisions]], [[attachment-decisions]],
[[record-extras-merge-decisions]].

**Trust (review W1).** vault_id is plaintext, so the function also checks key equality:
`local_state_tag` of both vaults compared with a plain `==`. That is the crate's only
honest option: no `subtle` dependency, no constant-time code of our own allowed, and the tag
is HKDF(vault key, salt = vault_id) that 01 §3 declares public, so equal tags <=> equal keys
and nothing secret-dependent is compared. `SameKey` + other key ->
`Malformed("backup is sealed under another vault key")`; `OtherKey` = caller's word (own
backup from before a key replacement, user asked); OtherKey with equal keys == SameKey.
Caller contract in the doc: backup fresh from unlock, regular non-symlink file in the
vault's own backups folder.

**Stamp is PER ITEM (review W2; the first cut was vault-wide and one far-future field
dragged every item to the ceiling).** `t_item = max(now, 1 + newest)`; `newest` = every
value the merge compares, for that id in BOTH vaults: item modified_at/deleted_at, 4
attribute stamps, field modified_at, removed_fields, removed_attachments, attachment
added_at, history replaced_at, removed_history. NOT `created_at` and NOT header slot stamps.
Ceiling (re-review the same day: one planted `u64::MAX` item must not deny every restore):
only an item the backup holds live or in its trash needs a STRICT win (`checked_add`), and
if it already carries u64::MAX the whole restore is
`Malformed("restore stamp exhausted at u64::MAX")`, vault unchanged; at MAX-1 it is restored
at MAX and its history stamps saturate and share MAX. An item the backup does not hold
never refuses: live -> deleted at `now.max(newest.saturating_add(1))` like `delete` (a
tombstone at MAX still wins by `deleted_at >= modified_at`); already deleted AND newest ==
MAX -> left untouched (`continue`; rewriting it would put other bytes, e.g. another device
id, under the same `(id, modified_at)` pair). Below the ceiling a trashed item is still
re-deleted at t. Staged in a map, committed with `items.extend`.

**Superseded 2026-12-11 (L-63, see [[l58-l63-decisions]]):** history `replaced_at` and
`removed_history` are no longer part of `newest`; new history entries walk to free stamps
from `t`; `RestoreReport.stamp` counts written stamps only, not an older history entry.

`RestoreReport.stamp` = max(now, every stamp written, every stamp carried over): includes
new history stamps past t and the stamps of a backup-only shell copied verbatim.

**Record-level keys under another key (re-review):** `take_keys = same_key && (merge gate)`;
when the keys differ ours are kept and an item we do not hold gets none.

**Other-key references (review W3).** When the keys differ, a backup ref that the current
vault does not hold by id and that has no successor is DROPPED and marked removed at t (the
marker makes the drop hold against a device still carrying the old ref). Same key: kept as
it is. An image icon naming a dropped ref keeps its value (names nothing; the app shows no
icon).

**Typed refusals (code review, same day).** `VaultError::RestoreRefused(RestoreRefusal)`,
`RestoreRefusal { OtherVault, OtherKey, StampExhausted }` (Copy, Eq, Hash, thiserror
Display, re-exported from lib.rs; a documented extension of the 01 §7 enum like
`FieldNotFound`). All three restore refusals are typed, `OtherVault` included;
`merge_from` keeps `Malformed("vault_id mismatch")` (changing it would ripple through
vault-sync and the ledger). The older `Malformed(..)` texts quoted further down in this file
no longer exist for restore. No exhaustive `match` on `VaultError` exists in any crate.

**Per id.**
- Backup live or trashed (`is_trashed`): item := backup clone; modified_at, 4 attr stamps
  (always `Some(t)`), every field stamp = t; trashed -> `deleted_at = modified_at = t`
  (window restarts); `created_at = merge_created_at(ours, backup)`; device_id = ours.
  - `removed_fields` = every id known to our item (fields + markers) or the backup's markers
    and not live in the backup, ALL stamped t (old markers are lifted on purpose: a stale
    peer that edited the field after the old marker would otherwise bring it back).
  - history = merge-style union minus union of removed_history, plus `(our value, t+i,
    field id)` for each field whose value differs and whose OUR-side kind `keeps_history`
    (i = 0,1,.. in backup field order: one stamp per entry, the set_field rule; field stamps
    stay t). This is what makes `restored.merge_from(pre_restore)` report `!changed()`: the
    merge's conflict-loser push finds the value "present by value".
  - attachments = backup refs, minus any id with a removal marker on our item or the
    backup's, each taken from the CURRENT vault when any current item holds that id;
    markers = union + `(id, t)` for every current ref of the item that is not kept.
- Backup purged shell or absent: ours live -> exactly `delete` at t (rule 3, counts
  `trashed`); ours trashed -> deleted again at t; ours purged shell -> UNTOUCHED; ours
  absent + backup shell -> copied verbatim.
- Record-level keys: taken from the backup iff `backup bound || (ours absent && ours
  unbound)`; the merge's gate.

**Do not repeat: never lift an attachment's `added_at`.** It looks like the way to make a
ref beat an older removal marker, but `merge_live` keeps an attachment marker when its ref
survives (unlike field markers) and `check_attachment_refs` (update / try_insert) refuses a
ref beside a marker for its id, so the merged item would be un-editable on every device, old
builds included. Hence the format limit: an attachment removal cannot be undone under the
same id (a ref removed after the backup stays removed; an unseen peer removal still removes
a restored ref).

**Re-sealed successors (coordinator follow-up, same day).** A key replacement gives every
ref a new id and marks the old one, so without more a pre-rotation backup stripped every
attachment. Rule: a CURRENT ref of the SAME item is kept (current id/key/nonces/added_at, no
marker) when it is not a backup ref, is unmarked, and equals in `name`, `size`, `added_at`
and `extras` a backup ref whose id OUR item marks removed (`resealed_from`). Those four are
all vault-sync's re-seal carries (`synced/rotate.rs`: new_ref + added_at + extras); nothing
records old id -> new id and a ref holds no content digest, so there is no stronger link.
Every match is kept (two candidates for one backup ref both stay). An `image` icon whose
value parses as a lost backup id is repointed (`to_string()`, lowercase hyphenated) only
when that ref has EXACTLY one successor; otherwise the backup's value stays (may name
nothing). Never across items; a marked backup ref without successor stays lost; a current
ref matching nothing is marked at t. `same_content` compares refs by id, so a rotated but
otherwise equal item counts `unchanged`.

**Why shells are left alone.** Re-arming a purged shell (`deleted_at = t-1`) would destroy
content a peer recovered, with no trash copy; same reasoning as `delete`'s no-op on shells.

**Other limits (documented on the fn):** an item/field/attachment neither vault holds a
trace of arrives as an ordinary addition (also when a losing tombstone dropped it whole);
merge cap past 64 markers. "Restored content" = visible state; history may gain values.

**Tests** `tests/restore.rs` (53 unit + 2 proptests: `restore_law(scenario, other_key)` runs the same law under one key and across a real key replacement (re-seal of every ref + `rotate`, enclave slot re-added so copies open without Argon2; `open` finds the file's enclave slot); the sim has Reseal, RemoveHistory, ClearHistory, ImageIcon ops and a non-ancestor backup (`unsaved` edits applied to the backup copy only, ids kept apart by `who`), attachment ids unique per step since a reused id can fake a ref+marker pair; `assert_wins_over` also asserts no ref beside its marker and that `update` accepts every item; seeds file
`tests/restore.proptest-regressions` came from mutation runs and is worth keeping).
Property precondition is `traceable(p, current, backup, restored)` per item; measured at 300
cases: 18.7k checks (77% against a differing older state), 2.6% skipped. Mutation list that
every test run should keep killing: field/attr stamps not lifted, no markers, our-side or
backup-side markers not lifted, deleted_at kept, no replaced history, history /
removed_history not unioned, backup ref instead of current, no marker for current-only refs,
marked refs brought back, t = now, t = newest, created-after left live, created_at backup's,
record keys never taken, device id not stamped, one history stamp, shell re-armed, backup
shell not copied; successors not kept, match without a marker on ours, match ignoring each
of name/size/added_at/extras, icon guessed when ambiguous, icon never mapped, icon mapped
for any lost ref, symbol icon mapped; SameKey accepts another key, OtherKey always refused,
other-key backup-only ref kept, same-key one dropped, dropped ref not marked, stamp ignores
the backup's item / our item / is `now` only, report ignores history / restored / trashed
stamps, history stamps not advancing; trash arm refuses at the ceiling, deleted item at the
ceiling rewritten (needs a restore by ANOTHER device id to show), every deleted item left
alone, restore arm saturates, other-key record keys taken, shell stamp not reported.

**At format 5 (2026-12-18, slice 8 of package 3; see [[format-5-decisions]], "SLICE 8 AS
BUILT").** Everything in this file still holds for a vault below 5 restoring a backup below
5, byte for byte (the history and attachment blocks of `restored_item` were moved, not
edited, into `restored_history` and `restored_attachments`). A vault at 5 replaces only the
history block by `lineage::settle_restore`: union of entries by id, id markers and legacy
stamps, a fresh value id for a changed value, the replaced value at `t` with no stamp walk.
A vault below 5 refuses a backup at 5 (`UnsupportedVersion`). The public doc of
`restore_content_from` has an "At format 5" paragraph; 02 and 03 §4 do not yet.

**Specs:** 02 and 03 §4 text was handed to the orchestrator (outside allowed files); 03 §2
"before-write hook" and §8 still say restore writes the backup bytes as they are.
