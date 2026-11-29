---
name: rotate-reseal-decisions
description: Security review 2026-11-28 L-29, vault-core part (2026-11-29) — change_password_and_rotate (atomic, 2 Argon2 runs, one header bump), attachment_refs, replace_attachment_refs (staged copies, one stamp per item, vault-wide new-id rule, icon repoint by parse-equality), merge outcomes and the whole-item residuals
metadata:
  type: project
---

Settled while adding the three `UnlockedVault` methods for L-29 (01 §3, 02 "keys"/"attachments",
03 §1.2). No format change, no fixture, no FORMAT_VERSION bump. See also
[[slot-management-decisions]], [[attachment-decisions]], [[recently-deleted-decisions]].

**`change_password_and_rotate(old, new, kdf, now)`**
- Order of fallible steps is `change_password`'s: `verify_password(old)` then
  `derive_kek(new, &kdf)` (which validates `kdf`); everything after is infallible, so atomicity is
  "all fallible work before the first write", not a rollback.
- Result = the two-call sequence up to randomness: one FRESH password slot (new id + nonce,
  `created_at` and slot extras carried) per password slot the header had, all wrapping the new
  random key under the new KEK; enclave/recovery/opaque dropped; `header.kdf = kdf`; `kdf_extras`
  and header extras untouched; format version kept (rotation never upgrades; v1/v2/v3 tested).
- **Deliberate difference:** header stamped ONCE (`stamp(now, prev)`); the two calls give one
  millisecond more. Argon2 runs 2 times (old under current params, new under `kdf`); the two
  calls run 3.
- `new == old` allowed = rotation under fresh salt/params.

**`attachment_refs()`** = `(item id, &ref)` over `self.items` (BTreeMap id order) then stored
`(added_at, id)` order; tombstones with refs included, stripped ones have none. Same order as
`attachment_ids()`.

**`replace_attachment_refs(swaps, now)`**
- Atomicity: swaps are applied to CLONES of the named items in a staging map; originals are
  replaced only after the last swap validated. Empty slice returns before anything (no restamp).
- One stamp per item: `floor = max(stamp(now, previous), added_at of every ref removed from it)`;
  every marker written by the call gets `removed_at = floor`; new ref `added_at` clamped to
  `<= floor` (not forced equal to the old one: 03 says the caller keeps it, core only clamps);
  `restamp(item, floor, device_id)`. `record_extras` untouched.
- **New-id rule (stricter reading):** a new id must not equal any ref id OR any removal-marker id
  on ANY item of the vault, nor another new id of the call (`taken` set). Blob names are
  vault-wide and a marker id may still name a quarantined blob. Old ids stay "taken", so a new
  id equal to an old id of the same call is refused too.
- Errors (all `Malformed`, messages reused): `unknown item`, `unknown attachment .. on item ..`
  (also the second of two swaps for the same (item, old)), `attachment <id>: ..` (validate_ref),
  `duplicate attachment .. on item ..`.
- **Icon:** kind `"image"` and `Uuid::parse_str(value) == old` (parse-equality, because the app
  and CLI READ with `parse_str` — uppercase/simple forms resolve too — and WRITE
  `id.to_string()`, lowercase hyphenated). Repointed value is `new.to_string()`; colour and icon
  extras kept; `icon_modified_at = Some(floor)`.
- **Trash:** `deleted_at` never touched, nothing stripped. A tombstone that held a ref holds the
  new one afterwards, so `has_content()` keeps `is_trashed()` true whatever `modified_at` did
  (the stamp half of the rule is never consulted). `expire_deleted` still counts from the
  unchanged `deleted_at`.

**Merge outcomes (tests/attachment_swap.rs, no merge code change):**
- Peer holding the old ref: converges on the new ref only (marker `removed_at = floor >=
  old.added_at`; the new id has no marker anywhere); peer's concurrent field edit survives; icon
  follows the swap (its stamp is the swap's).
- Peer concurrently REMOVED the old attachment: the new ref survives on both sides (different
  id), i.e. the removed attachment is back under its new id. Stated, not fixed.
- **Whole-item residuals (pinned by `whole_item_merges_take_one_side_whole_residual`):** when a
  tombstone is involved the merge takes one side whole, so (1) a peer delete stamped after the
  swap wins with the OLD ref, (2) a peer recover of a trashed item wins with the OLD ref
  (recover beats by `deleted_at`, whatever the swap's stamp), (3) a peer strip stamped before
  the swap loses and the content is back in the trash. In (1)/(2) the old blob is the one
  vault-sync deletes in phase 4, so the attachment reads Missing. Reported to the orchestrator
  2026-11-29 as open; if the owner wants it closed it is a vault-sync ordering question (merge
  disk state before the switch) or a merge-rule change, not something this method can fix.

**`replace_attachment_refs_and_rotate(swaps, old, new: Option, kdf: Option, now)`** (added the
same day, because the pair of calls was not atomic and `UnlockedVault` is not `Clone`): the ONE
entry point for vault-sync phase 3.
- `(None, None)` = swap + `rotate_vault_key(old)` (slot ids kept, 1 Argon2 run);
  `(Some(p), Some(k))` = swap + `change_password_and_rotate(old, p, k)` (fresh slots, 2 runs;
  `p == old` allowed); `(Some, None)` -> `Malformed("a new password needs kdf params")`;
  `(None, Some)` -> `Malformed("kdf params given without a new password")` (an error, NOT
  ignored: silently dropping params would be a surprise). Empty `swaps` allowed.
- Error precedence: combination, then swap errors, then rotation errors (Argon2 runs last, so a
  bad swap costs no derivation). Header stamped once, items as by `replace_attachment_refs`.
- **Structure (keep it):** both operations are split into a fallible `stage_*(&self)` and an
  infallible commit. `stage_attachment_swaps` returns the finished items (`BTreeMap<Uuid,
  Item>`, commit = `self.items.extend`); `stage_rotation(old, Option<(new, kdf)>)` returns the
  private `Rotation { slots, kdf, vault_key }` (no Debug), `commit_rotation` installs it and
  bumps the stamp. `rotate_vault_key` and `change_password_and_rotate` are now two-line wrappers
  over the same pair, so "equals the separate calls" holds by construction. Any future
  multi-part mutation should be built the same way: stage everything on `&self`, then commit.
- A new ref's `extras` are stored as given; nothing is copied from the old ref (caller's duty,
  documented on the method). Test gotcha: a reload returns `extras` in canonical CBOR key order
  (shorter key first), so write expected unknown keys in that order.

**Review follow-ups (same day, security review of the package: SHIP with warnings):**
- **Salt freshness:** `stage_rotation` refuses `change = Some((_, kdf))` with `kdf.salt ==
  header.kdf.salt` as `Malformed("kdf salt must be fresh")`, BEFORE any Argon2 run (so it wins
  over `WrongPassword`; in the combined call the order is combination, swaps, stale salt,
  password, kdf range). Reason: same password + same salt + same params = the same KEK, which
  the holder of the old one still has. Only the salt is compared (other costs changed with the
  old salt is still refused). `change_password` is deliberately unchanged (it keeps the key).
- **Not a ratchet** (documented on both rotation methods, pinned by
  `a_pre_rotation_header_with_a_later_stamp_undoes_the_rotation_in_a_merge`): header merge is
  LWW, so a pre-rotation vault with a later header stamp brings the old slots and key back.
  After `rotate_vault_key` alone the same password AND anyone holding the derived KEK open the
  new file (salt/params unchanged).
- **`added_at` of a new ref = `min(given, floor)`**: above the floor lowered, at or below kept;
  never raised, never copied from the old ref (the spec sentence was corrected to this).
- **Pinned merge residuals** (tests `w2_..` to `w5_..` in tests/attachment_swap.rs): W2 swap
  after a peer's unsynced `delete_permanently` puts the item back in the trash on both and it
  stays for the rest of the retention window; W3 swap after a peer's unsynced delete of the
  live item resurrects it; W4 swap on a tombstone loses whole to a peer's unsynced edit of the
  live item (old ref, new ref gone); W5 marker cap: 65 attachments swapped, two devices settle
  at 64 markers, a third device still holding the old refs brings exactly 1 back.
- Test gotchas: with more than 64 markers a merge of two identical copies is NOT idempotent on
  first contact (the cap fires when neither side holds the refs), so use a settle loop, not
  `converge`. `rewrite_with_key`/`manifest_key` unlock with `pw()`, so they cannot re-seal a
  file whose password changed; go through the API (`remove_slot`) instead. A vault with two
  password slots is built by taking a copy's `change_password(pw, second, header.kdf)` slot and
  pushing it into the original header with `rewrite_with_key`. Both surviving mutations
  (dropping the slot-extras carry, not stamping the swapper's device id) are now killed.

**How to apply:** vault-sync phase 3 should call `replace_attachment_refs_and_rotate` and
nothing else; the two single calls remain for other uses. Any new write path for refs must keep
the vault-wide id rule in mind. Test helpers: `resealed(&old)`, `items_of`/`snapshot` (header + per-item
`(id, modified_at, encode_item_plain)`), `with_header_of(current, earlier)` in
tests/rotate_with_password.rs for "earlier header on current body".

**2026-11-29 update (format version 4):** "Not a ratchet" is true only below version 4. At 4 `commit_rotation` adds 1 to `header.key_epoch` and the header merge ranks it before the stamp; the pinned test is now `below_version_4_a_pre_rotation_header_with_a_later_stamp_undoes_the_rotation_in_a_merge` (on `v3_vault()`) with a v4 twin. See [[v4-format-decisions]].
