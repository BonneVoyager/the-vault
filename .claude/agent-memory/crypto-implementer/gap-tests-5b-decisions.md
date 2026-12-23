---
name: gap-tests-5b-decisions
description: 2026-12-23 follow-up of package 5a — the 15 GAP/mixed vault-core tests closed at 5 (unknown_keys_v5.rs replaces pre_v3_unknown_keys.rs, stripped-ids payload as the content check, v5_codec renames), breaks shown, strict set = the four flip tests
metadata:
  type: project
---

Follow-up of [[delete-below5-tests-5a-decisions]]. Test code only, src untouched.

**What moved where:**
- `tests/pre_v3_unknown_keys.rs` -> `tests/unknown_keys_v5.rs` (whole file moved, helpers
  byte-identical). Fixture rows: canonical dups on v5-basic, v5-meta, v5-from-v3-meta,
  v5-history; read-back on v5-basic, v5-from-v1-basic, v5-meta, v5-from-v3-meta; structural
  proptest bases [v5-meta (has an OPAQUE slot + keys at every site: the v1-forward stand-in),
  v5-from-v3-meta]; unlock+save proptest on v5-basic, renamed `an_accepted_v5_file_...`.
- forward_compat `malformed_field_kinds...`: payload = encode_item_plain_for(5) of a vault
  item with one text field, edited at `kind` only, decoded at 5.
- **"Content without ids" at 5** (restore other_key..., v4_binding `content()` for the five
  collision tests): clone, fields rev=None + prior empty, history rev=None,
  removed_history_ids cleared, encode at the vault's version: None revs are written under
  derived ids, so equal iff content equal (history order is the sorted order at 5, not
  memory order: the only weakening).
- roundtrip canonical_cbor_item_plain: literal key list on the at-5 payload (below-5 decode
  half = subject gone); unknown_keys_survive_roundtrip: vault's own version.
- v5_codec: renamed `at_5_the_three_names_are_never_written_from_unknown_keys` (`old` built
  by hand from the at-5 tree, as the read at 4 gave it) and
  `the_write_order_at_5_is_a_function_of_content` (kills M10, with `the_payload_at_5_...`).
  Campaign 2026-12-23: all 17 mutants killed in strict mode; record in chat-scratch
  `f5-keep/pkg5b/`.

**Breaks shown (src by hand, undone):** dup check on Debug form instead of written_key_bytes
-> canonical-dups test + both proptests fail (proptests ~15/16 runs at 64 cases, random
seed); `if false &&` on survives_rewrite -> read-back test + both proptests; field `kind`
missing defaulted to text -> forward_compat test. A break run leaves a
`*.proptest-regressions` file: delete it.

**Scratch:** /tmp/rv5-5b (tools copied from the chat-scratch pkg5a tools, paths rewritten,
target dir reused from /tmp/rv5-5a). Strict failing set after: exactly the four flip tests.
