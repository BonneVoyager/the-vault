---
name: switch-min5-7a-decisions
description: 2026-12-23 package 7a of the removal of formats 1-4 — MIN_FORMAT_VERSION = 5 (the switch), the vault-core tests retargeted to "refused at parse", tests/version_range.rs, check order at the prefix, what still takes a version below 5, fuzz label_rule oracle, strict set after the switch, mutants S1/S2
metadata:
  type: project
---

Package 7a (after [[gap-tests-5b-decisions]], [[delete-below5-tests-5a-decisions]]). The
orchestrator set `MIN_FORMAT_VERSION = 5` in `format.rs` (and the `UnsupportedVersion` doc);
my part was tests, fuzz and the proof. No non-test `src/` edit, no fixture touched, pins
(`pins_v5_codec.rs`, `pins_v5_merge.rs`, `fixtures_v5.rs`, `common/v5_pins.rs`) unchanged.

**The rule (binding from now on):** a file labelled 1 to 4 is `UnsupportedVersion(label)` at
parse on both parsers, like 0 and anything above 5; `LockedVault` has no constructor but
`parse`, so no unlock path exists for such a file and no Argon2 runs. The files `v1-*` to
`v4-*` (17: 7, 4, 2, 4) stay in `tests/fixtures/` as REFUSED inputs until the fixture package.

**Check order at the prefix (code, and 01 §1 "Versions read" as rewritten 2026-12-23 says
the same; the spec only leaves open that a 4 to 9 byte file with a wrong magic is
`BadMagic`, not `Truncated`):** `< 4` bytes `Truncated` -> magic `BadMagic`
-> `< 10` bytes `Truncated` -> version `UnsupportedVersion` -> `header_len` past EOF
`Truncated` -> the rest `Malformed`. So a 6 to 9 byte file labelled 4 is `Truncated`, not
`UnsupportedVersion(4)`; from 10 bytes on the label decides whatever follows. Pinned by
`version_range::the_prefix_is_checked_before_everything_after_it` (every cut of all 17 files).

**What the switch failed (4) and what was flip-sensitive but green (2):**
- `v3_binding::prefix_downgrade_of_a_v5_file_opens_nothing`, `key_path_reports_the_same_tamper_kinds`
  (sync), `v4_binding::a_relabelled_file_opens_nothing_on_any_path`: relabel 5 -> 1..4 was
  `WrongPassword` (AADs), now `UnsupportedVersion(label)` at parse; rows 0 and 6 added.
- `field_id::new_vaults_are_current_version_and_version_1_still_reads` -> `..._is_refused`
  (`MIN == 5`, `v1-basic` refused).
- green but vacuous: `v4_binding::no_single_bit_flip...` had `Err(_) => "prefix"`; now every
  prefix verdict is named and placed (BadMagic bytes 0..4, UnsupportedVersion bytes 4..6
  with the 16 labels one bit from 5, Truncated bytes 6..10), any other error panics;
  `parser::unsupported_version` gained rows 1..4.
- The relabel direction that STILL parses is old -> 5: a genuine v3 file relabelled 5 parses
  and is `WrongPassword` by password and by its own vault key (kept in `v4_binding`, key from
  `v5-from-v3-meta`); `version_range::an_older_file_relabelled_5_parses_and_opens_nothing`
  does it for all 17 (own key for the 9 with a `v5-from-<name>` successor).

**Helpers:** `common::v3_vault`, `v4_vault` deleted; `relabel` stays. `rewrite` cannot be
used on a file labelled below 5 any more (it parses): build at 5, then relabel.

**Still accepts a version below 5 (for the code-deletion packages; none reachable from a
file):** `Header::from_bytes/from_value(_, v)` (no range check; `key_epoch` read only from
4), `Header::to_value/to_bytes` (omits `key_epoch` below 4, so `VaultFile::to_bytes` with a
lowered `header.format_version` is NOT a pure relabel on a file with an epoch; found by a
failed byte-equality assertion), `Header::digest` (v1.1 digest below 3), `slot_aad`,
`item_aad`, `manifest_aad` (any u16), `item_record_digest` / `manifest_record_digest` (None
below 3), `record_hash` (None below 4), `encode_item_plain` (ALWAYS the below-5 payload),
`encode_item_plain_for` / `decode_item_plain` (old shapes below 5, derived field ids at 1),
`encode_manifest` / `decode_manifest` (pairs shape), `decode_manifest_for`, private
`upgrade_format_to` / `enter_version`, and public `upgrade_format` (no version argument; at
5 it returns Ok before looking at the password: pinned by
`version_range::upgrade_format_changes_nothing_at_5`, which goes with the function).

**Strict mode after the switch:** exactly ONE test fails strict:
`upgrade_format_changes_nothing_at_5` (the instrument panics at `upgrade_format_to`'s
entry). The instrument's parse anchor still applies textually but is unreachable.

**Fuzz:** every target was already on format 5 bases (5c); no oracle assumed an old
fixture opens. New oracle `label_rule` in `vault_parse`: with magic and a whole prefix, a
label other than 5 is `UnsupportedVersion(label)` and nothing else, what parses is at 5.

**Found on the way:** `cargo clippy -p vault-core --all-targets` WITHOUT `--features sync`
failed on `tests/unstamped_v5.rs` (`let mut opened` only pushed under `cfg(feature =
"sync")`); fixed with `#[allow(unused_mut)]`. The workspace clippy unifies `sync` in and
never sees it: run the per-crate clippy both ways.

**Technique:** scratch `/tmp/rv5-7a` (tools from `/tmp/rv5-5b/tools`, target dir
`/tmp/rv5-5a/target` reused; the rsync of the tree must NOT exclude `assets`:
`crates/vault-core/assets/eff_large_wordlist.txt` is `include_str!`ed). Mutants S1
(`MIN_FORMAT_VERSION = 4`) and S2 (`1..=FORMAT_VERSION` in the range check) appended to
`mutants.py`, run in FULL mode (in strict mode the instrument's panic would do the killing).

**Results 2026-12-23:** vault-core 756 passed / 5 skipped, with `--features sync` 773 / 5
(749 and 766 before; +7 tests, all in `version_range.rs`). S1 and S2 each killed by the same
9 tests in full mode (5 of `version_range`, `field_id`, `parser::unsupported_version`, the
`v3_binding` and `v4_binding` relabel tests; with `sync` two more). The 17 older mutants all
die in strict mode (2 to 13 tests each beyond the one strict failure). Fuzz 120 s each, no
crash: vault_parse 944,827 (and 494,771 on the final source), vault_unlock_key 124,123,
vault_unlock_password 33,137, inner_payload 258,804, merge_pair 5,061. Record kept at
chat-scratch `f5-keep/pkg7a/` (tools, statuses, fuzz log tails).
