---
name: verified-slots-reseal-mac-decisions
description: 2026-12-04/05 security review L-52 + I-35 + owner-approved local_state_mac + manifest-ids-strictly-increasing reader rule + duplicate attachment id handling in vault-core — "verified password slot" rule per path (unlock of never-stamped pre-3, every rewrite below 3 stamped or not, v3+ untouched), verify_password now requires "unwraps to THIS vault key" via local_state_tag ==, ResealRefused(ResealRefusal) completeness rule for replace_attachment_refs_and_rotate only, local_state_mac_key/HMAC wrappers + hmac dep, Malformed("manifest: ids not strictly increasing") after pair+hash checks (debug_assert in serialize, not in the public encoder), one attachment id twice on an item (decoder accepts, rotation/swap refuse, remove takes every copy, update never adds one), test helpers
metadata:
  type: project
---

Settled 2026-12-04/05 fixing security review 2026-12-04 **L-52** and **I-35**, plus two
coordinator additions. No format change, no `FORMAT_VERSION` bump, no fixture. Extends
[[pre-v3-unlock-drop-decisions]] (opaque-slot drop) and [[rotate-reseal-decisions]];
supersedes the lines in [[slot-management-decisions]] saying `verify_password` passes when
"any password slot unwraps" and that every password slot is always re-wrapped.

## L-52: verified password slots

**Definition (`password_slots_verified_by(header, kek, tag)`):** a `password` slot is
verified by a KEK iff its tag opens under that KEK with the slot AAD AND the unwrapped key
has the session's `local_state_tag` (`crypto::local_state_tag(key, vault_id)`, compared
with `==` like restore does; no key bytes are ever compared). Keeps EVERY slot that passes
(two slots under one password both stay), not just the one that opened.

**Per path:**
- `LockedVault::unlock(password)` and `unlock_with_kek` on a slot of kind `password`: for a
  header below 3 WITHOUT `slots_modified_at`, the returned vault holds only verified
  password slots (step 6, after `drop_unbound_plaintext_keys`). `LockedVault` unchanged.
- `unlock_with_kek` on an enclave/recovery slot, `unlock_with_key`: can verify none and
  must not drop the genuine one (the save would open with no password), so ALL password
  slots are kept, unverified.
- `upgrade_format`, `change_password`, `stage_rotation` (all three rotations): for every
  header below 3, **stamped or not**, only verified slots are re-wrapped/replaced; the
  rest are dropped. From version 3 on every password slot is kept, as before.
- Stamped pre-3 header at unlock: all kept (same as opaque slots under a stamp).

**Why stamped headers are covered at rewrites (my interpretation, stricter reading):** a
pre-3 stamp can be a blind first save of a planted file (L-02; an older build, or a
key-slot session after vault-sync's password verification, which only VERIFIES and keeps
the Touch-ID-opened vault). Also a stamped peer header is adopted whole by the header
merge, so planted slots come back into a password session (pinned by
`planted_slots_adopted_from_a_peers_blind_save_are_dropped_by_the_upgrade`). And
`change_password` would launder them: replaced slots come out under the new KEK and pass
any later verification. Nothing is lost: every rewrite already left all password slots
under ONE password. Not applied at unlock under a stamp: two devices would hold different
slot sets under one stamp depending on how each was opened.

**`UnlockedVault::verify_password` is stricter in EVERY version:** returns `(kek,
verified ids)` and fails `WrongPassword` when the KEK verifies none (was: any password
slot opens, whatever it holds). Closes: key-slot session on a never-stamped file + a slot
planted under the planter's own password (they can derive that KEK, salt is plaintext) ->
`upgrade_format(planter's password)` used to pass and wrap the REAL key under it.
`LockedVault::unlock` still takes the first slot that unwraps (unchanged).

**SUPERSEDED 2026-12-07 by [[unverifiable-key-slots-decisions]]:** enclave/recovery slots
planted in a never-stamped pre-3 file used to survive a password unlock and its saves; a
password unlock now drops them with the unverified password slots and the opaque ones. They
still survive an unlock through a key slot or the vault key, and a stamped header.

**Header sizes measured:** from a planted pre-3 file, after upgrade or `change_password`:
338 bytes (one password slot + stamp); after a rotation 349 (`key_epoch` 1). Core's only
general guarantee is still `MAX_HEADER_LEN` (longest that parses 1,023,482; known keys
alone at 256 slots 40,442): a v3/v4 header with > about 110 slots or a newer writer's
unknown keys exceeds vault-sync's 16 KiB snapshot cap.

**Residual:** a v3/v4 file that a pre-fix build already upgraded from a planted file has
the planted slots bound; nothing tells them from genuine ones.

## I-35: complete swap set

`replace_attachment_refs_and_rotate` calls `check_swaps_cover_every_ref` after the
argument-combination check and before staging: the `(item, old id)` pairs of `swaps` must
equal `attachment_refs()` exactly, each once. New `VaultError::ResealRefused(ResealRefusal)`
with `Unknown { item, attachment }` / `Duplicate { .. }` (first offending swap in call
order) and `Missing { .. }` (first uncovered ref in `attachment_refs()` order), exported
from the crate root. Order of errors: combination (`Malformed`), `ResealRefused`, remaining
swap errors (`Malformed`: invalid new ref, new id taken), stale salt, password, kdf.
- `replace_attachment_refs` is NOT changed: partial swaps are its purpose (key stays), and
  its unknown item/attachment stay `Malformed` with their texts.
- `rotate_vault_key` / `change_password_and_rotate` still swap nothing and check nothing.
- Empty `swaps` is accepted only when the vault holds no reference.
- The workspace builds without changes (nobody matches `VaultError` exhaustively).
- Ledger check that fails by design: `qa/spec-checks api_1130::ap05_replace_and_rotate_atomic`
  (rotates with one of several refs swapped).

## local_state_mac (owner decision 2026-12-04, 01 §3)

`Keys.local_state_mac_key = HKDF(vault_key, vault_id, "vault/local-state-mac/v1")`;
`UnlockedVault::local_state_mac(&self, msg: &[u8]) -> [u8; 32]` and
`verify_local_state_mac(&self, msg: &[u8], mac: &[u8]) -> bool` (`hmac` crate
`verify_slice`; any length but 32 is false). `hmac = "^0.12.1"` is a direct dependency
(already in the lock via `hkdf`; the three lockfiles gain one line each). Message is
opaque; the caller's fixed ASCII label is the caller's duty. Pinned vectors (vault key
0x42 x 32, vault id 00112233-4455-6677-8899-aabbccddeeff, from Python hmac/hashlib): key
`a9f31167...22304704`, MAC of `vault/touch-policy/v1 test message` `f885d4d4...e7caba0c`.
Integration tests rebuild the MAC from the vault key (`vault_key_with` + `hkdf_of` + the
`hmac` crate) since the key is not readable through the API. The HMAC state on the stack is
not wiped (no zeroize in hmac 0.12), same as the HKDF state.

## Manifest ids strictly increasing (2026-12-05, orchestrator decision; reader tightening)

Unlock, every version 1 to 4, AFTER the pair and record-hash comparisons and before the
extras-digest step: `expected.windows(2).any(|w| w[0].id >= w[1].id)` ->
`Malformed("manifest: ids not strictly increasing")`. At that point the entries equal the
sorted record pairs, so the rule is exactly "one id on two records". No format change, no
bump, no fixture: every committed `vault.rs` (23 commits checked) kept items in a
`BTreeMap<Uuid, Item>` and `serialize` walks it; no other crate writes a manifest; all 16
fixtures open. Record order and position stay unbound (reversed/rotated bodies open).
- Closed: a key holder's manifest listing an id twice over a body carrying it twice used to
  open, the LAST record in file order won, and a keyless swap of two records rolled the
  item back.
- **Deviation from the instruction:** the `debug_assert` of the property sits in
  `UnlockedVault::serialize` (the one production writer), NOT in the public
  `format::encode_manifest_entries`: `fuzz/fuzz_targets/inner_payload.rs` and
  `tests/binding_props.rs` round-trip arbitrary entry lists through that encoder and
  cargo-fuzz builds with debug assertions, so an assert there would crash the fuzz target.
- Outcomes pinned in `tests/duplicate_ids.rs`: two stamps listed, old record first ->
  `Malformed` (also after the keyless swap); sealed in the other entry order ->
  `Tampered(Manifest)` (pair check) in both record orders; same `(id, modified_at)` twice:
  below 4 `Malformed` in both orders, at 4 one sealing order is `Malformed` and the other
  `Tampered(Manifest)` (hash check first). Keyless constructions unchanged (copy added /
  replaced -> `Tampered(Manifest)`, relabelled -> `Tampered(Item(id))`).

## One attachment id twice on one item (2026-12-05 review of the I-35 fix)

The decoder accepts it (NOT tightened: an existing file must open); no call writes it.
- `check_swaps_cover_every_ref` first walks `attachment_refs()` and refuses the first pair
  held twice with `ResealRefused(Duplicate)`, whatever the swaps say (the check used sets,
  so one swap passed and the second copy stayed beside the marker).
- `replace_attachment_refs`: an old id the item holds twice ->
  `Malformed("duplicate attachment <old> on item ..")`.
- `remove_attachment_ref` removes EVERY copy of the id; one marker at
  `max(stamp, newest added_at of the copies)`.
- New `check_attachment_ids(item, before)` (separate from `check_attachment_refs`, which
  restore also debug-asserts on items taken from a backup file): `try_insert` allows an id
  once; `update` allows it as often as it was held before the call (min 1), so an item read
  with a duplicate stays editable and can be repaired by dropping a copy in the closure,
  but can never gain one. Message `duplicate attachment <id> on item <item>`.
- `ResealRefused` is reported BEFORE the password is verified (documented; it reveals only
  what `attachment_refs()` shows on the same open vault and saves an Argon2 run).
- Test helper `common::reseal_item(bytes, &item)`: seals one item record from an `Item` as
  given with the item key and reseals the manifest; the way to put an item no call would
  write into a file.

## Test techniques (tests/planted_slots.rs)

- `plant(bytes)`: 12 well-formed password slots around the genuine one (8 random, 2 copies
  of the genuine slot under other ids before/after it, 1 under the planter's own password
  with the right AAD, 1 random at the front). `planted()` = plain `rewrite` of a
  never-stamped fixture; `planted_and_stamped()` = `rewrite_with_key` on a stamped pre-3
  file (the blind first save).
- `slot_wrapping(bytes, id, kind, kek, key)` + `kek_of(password, kdf)` (argon2 +
  chacha20poly1305 directly): any slot for any KEK; a genuine enclave slot in a
  never-stamped file is built this way from `vault_key_with`.
- `rewrites()`: the six calls that verify a password and rewrite password slots, each
  returning the password that opens afterwards. A rotation test must pass
  `complete_swaps(v)` now, never `&[]`, when the vault holds references.
