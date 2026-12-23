---
name: upgrade-removal-11a-decisions
description: 2026-12-23 package 11a of the removal of formats 1-4 — upgrade_format / upgrade_format_to and the below-3 unlock tail deleted from vault-core; what was left for 11b/11d and why (enter_version has callers in five.rs and commit_rotation), private signature changes, doc-link rule, mutant campaign at /tmp/rv5-11a
metadata:
  type: project
---

Package 11a (after [[switch-min5-7a-decisions]]). Deletion only; pins
(`pins_v5_codec.rs`, `pins_v5_merge.rs`, `fixtures_v5.rs`, `common/v5_pins.rs`) and every
fixture untouched.

**Deleted (vault.rs):** pub `UnlockedVault::upgrade_format` and private `upgrade_format_to`;
the unlock tail of `unlock_with_vault_key` (`if version < PLAINTEXT_BINDING_VERSION`: the
three drops of unlock step 6); `drop_unverifiable_key_slots` (its only caller was that
tail); the `password_kek` parameter of `unlock_with_vault_key` (now two arguments:
`(vault_key, key_unverified)`); `verify_password_slots` returns the vault key only (the KEK
it derives dies inside it). Module docs: unlock steps are now 1 to 5.

**Left in place, by the package cut (do not delete in a package that does not own the
caller). State after 11b + 11c: see [[merge-removal-11bc-decisions]] (the `five.rs` call,
`entering`, `format_4_rules_only` and the `settle_write` gate are gone). State after 11d: see
[[gates-removal-11d-decisions]] (everything in this list is deleted):**
- `enter_version`: still called by `five.rs` `merge_from_5` (`if ours_at < peer_at`, 11b)
  and by `commit_rotation` (`rotation.format_version != header.format_version`, 11d).
  The task named it for 11a, but deleting it means editing the live merge and the rotation,
  which the same task put out of bounds. Reported as the one interpretation of the task.
  Whichever of 11b / 11d lands second deletes it: clippy's dead_code will demand it.
- `drop_unbound_plaintext_keys`: one caller left, `enter_version`; goes with it.
- `drop_unverified_password_slots`: one caller left, `change_password` below 3 (11d).
- `format_4_rules_only`: caller `restore.rs` `if !at_5` (11b).
- `lineage::forget_ids`: `enter_version`, `five::entering` (11b), `settle_write` below 5.
- Nothing needed `#[allow(dead_code)]`: no item lost its LAST caller here.

**`lineage::enter_format_5` stays whatever the later packages do:** the backstop in
`five::merge_items` (`!(has_ids(ours) && has_ids(theirs))`) calls it and is live at 5; so
do the lineage unit tests. The encoder backstops in `format.rs` call `Rev::for_value` /
`Rev::for_entry` directly, not `enter_format_5`.

**Tests:** deleted `version_range::upgrade_format_changes_nothing_at_5` (the one test of
the function); `fleet5.rs` and `mutators5_tests.rs` each lost `, None` in a call of the
private `unlock_with_vault_key`. No `#[ignore]` generator called the upgrade any more (5a
removed them), no ledger check called it (comments only); the ledger got a README line.
`planted_slots::rewrites_at_5` still filters a row named "upgrade_format" that no longer
exists: harmless, left.

**Doc rule used:** baseline `cargo doc -p vault-core --no-deps --features sync` had 24
warnings, all "links to private item", none unresolved. After a deletion every intra-doc
link to the deleted item is turned into a plain code span (also in docs of later packages'
code: `merge.rs`, `five.rs`, rotation docs), so there are still no unresolved links (21
warnings now). The prose of those later-package docs still describes the upgrade in places.

**Proof that no vault below 5 exists in memory:** `LockedVault` is built by `parse` only
(label 5 or `UnsupportedVersion`), `UnlockedVault` by `create` (5) or an unlock; the only
writes of `header.format_version` are `enter_version` and the frozen `merge.rs:364`, both
copying another vault's version; no public `&mut Header`.

**Results 2026-12-23:** vault-core 755 passed / 5 skipped, with `sync` 772 / 5 (one test
fewer than 7a); workspace without app and macos 1536 / 7 skipped; ledger 577. Strict mode
(instrument without the `upgrade_format_to` anchor, `tools/instrument-11a.py`): ZERO strict
failures on the unmutated tree. All 19 mutants still apply and die, none by the
instrument's panic: S1 9, S2 9 (full mode); M01 7, M02 6, M03 11, M05 4, M06 2, M07 2,
M09 2, M10 2, M11 8, M12 4, M13 2, M14 2, M15 2, M16 12, M17 2, N1 2, N2 13 (each one
fewer than in 7a where the deleted test was the standing strict failure). Record at
chat-scratch `f5-keep/pkg11a/` (tools with paths set to `/tmp/rv5-11a`, statuses, log);
target dir `/tmp/rv5-5a/target` reused. A full campaign takes about 50 minutes (2.5
minutes per mutant, each a rebuild of every test binary).

**Technique notes:** rsync of the tree while the ledger runs races with
`qa/spec-checks/tmp/` (errors, harmless; only `crates/` matters). The ledger's nextest run
after the workspace run in one command exceeds a 10 minute foreground limit: run it alone.
