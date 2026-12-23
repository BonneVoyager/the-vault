---
name: gates-removal-11d-decisions
description: 2026-12-23 package 11d of the removal of formats 1-4 — every version gate left in vault.rs and vault/*.rs resolved to its format 5 branch (unlock step 5, mutators, password change, rotation, serialize, insert); what was deleted with them, what stayed and why (format_version in the header rank, has_no_ids as a test tool), private signature changes, mutants R1-R6, results
metadata:
  type: project
---

Package 11d, after [[merge-removal-11bc-decisions]] and [[upgrade-removal-11a-decisions]].
Source only (`vault.rs`, `vault/lineage.rs`, one doc sentence in `vault/merge.rs`): NO test,
fixture, ledger check or fuzz target edited, deleted or rebased. `format.rs` untouched (the
next package owns it); every call into it passes the same version value as before.

**How each gate resolved (do not re-derive):**
- Unlock step 5 (`if version >= PLAINTEXT_BINDING_VERSION`): the `for e in &expected` loop
  stays, un-nested, same position after the strictly-increasing check. Deleted: the else
  branch (`Malformed("manifest: record digest in a version N file")`). Nothing else in
  `unlock_with_vault_key` was touched, comments included (they still speak of versions 3/4).
- `set_field`: `before = item.clone()` always; the by-stamp walk, the `history stamps ..
  exhausted` error, the `HistoryEntry { rev: None }` push and the call of the stamp-keyed
  `merge::normalize_history` are gone. `settle_write(item, Some(&before))` is unconditional.
- `remove_field`: `lineage::normalize(item)` unconditional (LIVE at 5, mutant M17).
- `remove_history_entry`: the existence check, then `delete_history`; the tail that pushed
  the stamp onto `removed_history` is gone. No mutator writes the legacy list any more;
  it is still read, normalised, merged, restored and purged.
- `remove_history_entry_by_rev`: `below_5 ||` dropped. `clear_history`: `delete_history` only.
- `prepare_insert(item, held: bool, now, device_id)`: was `(.., replaced: Option<Millis>,
  .., version)`. `held` is refused first (LIVE at 5, mutant M16). Deleted as consequences:
  the floor `existing + 1`, `record_extras.remove(&id)` in `try_insert`, and in `measure`
  the skip of a stored item a pending one replaces (now a `debug_assert!` that no pending
  id is stored). `serialized_len_with`: `held = pending.contains_key || items.contains_key`.
- `change_password`: `drop_unverified_password_slots` call gone (every password slot is
  replaced). `verify_password` returns the KEK alone (`Result<Key32, _>`), was `(kek, set)`;
  it still computes the verified set and fails on an empty one.
- `stage_rotation`: `version = self.header.format_version`, every password slot kept, each
  keeps its unknown keys. `Rotation.format_version` field gone. `commit_rotation`: no
  `enter_version`, `key_epoch.saturating_add(1)` unconditional.
- `serialize`: `debug_assert!(items.all(has_ids))` unconditional; the "below 5 no ids"
  assertion gone.
- Deleted whole: `enter_version`, `drop_unbound_plaintext_keys`,
  `drop_unverified_password_slots`, `lineage::forget_ids`.

**Kept although listed:**
- `h.format_version` in the rank of `five::peer_header_wins`. Proof it is redundant today:
  no code writes `header.format_version` after construction (grep `format_version\s*=` in
  `src/vault.rs` and `src/vault/` is empty), `create` writes 5 and both parsers refuse any
  other label, so the first tuple element is equal and Rust's lexicographic tuple order
  is the order of the rest. Kept anyway: 03 §5 states the tuple with it (spec is binding,
  not ours to edit), it is not a formats-1-4 gate but the rule "a later version's header
  wins", which a format 6 beside 5 needs again (every slot AAD binds the version), and
  M02 guards exactly the slip of dropping `key_epoch` with it. One line for the owner.
- `lineage::has_no_ids`: `import5_tests.rs:61` (must stay untouched) uses it on items an
  importer built. Now `#[cfg(test)]`, doc reworded.
- `new_slot(format_version, ..)` keeps its parameter: it feeds `format::slot_aad`.
- `merge::normalize_history` (stamp-keyed): one caller left, `import.rs:1024`.
- The `work` hook: still counting for nobody (see 11bc note).

**Doc rule as in 11a/11bc:** a kept item's doc is edited only where it states a deleted
branch as current behaviour (`insert`, `try_insert`, `update`, `set_field`, `remove_field`,
the three history calls, `change_password`, the rotations, `serialized_len_with`,
`prepare_insert`, `measure`, module doc step 5, `ids_eq`). Docs that still speak of old
versions and were left: module doc steps 3-5, the unlock body comments, `key_epoch()`,
`add_enclave_slot` ("a never-stamped file below version 3"), `serialize`. rustdoc: 18
"links to private item" warnings (19 before), none unresolved.

**Mutants:** `mutants-11d.py` = the 11bc set with M16 / M17 re-anchored on the resolved
code, plus R1 (rotation does not raise `key_epoch`), R2 (unlock step 5 loop deleted), R3
(`set_field` without `settle_write`), R4 (rotation drops slot unknown keys), R5
(`serialized_len_with` forgets `pending` in `held`), R6 (`change_password` without
`verify_password`). `instrument-11d.py` keeps only the format.rs anchors and the two
"below 5" anchors in unlock and serialize.

**Results 2026-12-23:** vault-core 755 / 5 skipped, with `sync` 772 / 5; workspace without
app and macos 1536 / 7; ledger 577 (run alone, quiet machine). Source +103 / -431, tests
0 / 0. Strict mode: zero failures unmutated. Killers, none by the instrument's panic:
S1 9, S2 9; R1 21, R2 7, R3 58, R4 2, R5 3, R6 4; M01 7, M02 6, M03b 11, M05 4, M06 2,
M07 2, M09 2, M10 2, M11 8, M12 4, M13 2, M14b 2, M15 2, M16 12, M17 2, N1 2, N2 13 (same
killer sets as 11c but for the proptest seeds of M16 / M17). Fuzz 120 s each beside the
campaign, no crash: vault_unlock_key 84,174, vault_unlock_password 21,348, inner_payload
209,676; `seed.sh` left no diff.

**Technique:** `/tmp/rv5-5a/target` was gone (temp cleaner); the campaign built into
`/tmp/rv5-11a/target` and a mutant run took about 1 minute on a quiet machine (26 runs in
about 25 minutes). The owner committed 11b + 11c (`0664616`) while this package was in
work, so the patch is `git diff` against HEAD. Record at chat-scratch `f5-keep/pkg11d/`:
`pkg11d.patch`, tools, statuses, campaign log, fuzz log tails.

**DONE in 11e, see [[codec-gates-removal-11e-decisions]] (no parameter was dropped, so
no call site below moved). The list as it stood:** constants `PLAINTEXT_BINDING_VERSION`,
`RECORD_HASH_VERSION`, `KEY_EPOCH_VERSION` (gates at about 295-307, 1856, 1892, 1969,
3080), `VALUE_ID_VERSION` gates (2458, 2536, 2650, 2675, 2763, 2931, 2988), the
`format_version >= 2` field-id arm (2518), `PRE_VALUE_ID` (2744); pub functions with no
caller in `src/`: `encode_item_plain` (2739), `encode_manifest` (3028), `decode_manifest`
(3066), `SlotKind::from_raw` (1543). `vault.rs` passes a version into `slot_aad`,
`item_aad`, `manifest_aad`, `manifest_record_digest`, `item_record_digest`, `record_hash`,
`decode_item_plain`, `decode_manifest_for`, `encode_item_plain_for`: if 11e drops those
parameters, the call sites are in `new_slot`, the three slot unwraps, the unlock, the two
rotations, `serialize`, `serialized_len_with`, `measure`, and `five::item_order`.
