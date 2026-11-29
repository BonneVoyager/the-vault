---
name: pre-v3-unlock-drop-decisions
description: 2026-11-28/29 security review L-26/L-27/I-17 in vault-core — canonical duplicate-key check (written_key_bytes) + rewrite-stability rejection of unknown entries (survives_rewrite, bignum over indefinite string), every unlock path drops plaintext unknown keys of a file below version 3 and the opaque slots of a NEVER-STAMPED pre-3 header, bounded Malformed text (64 chars, sealed maps never quoted), test techniques (RawFile/wild/verbatim/sealed_spelled/reseal/stamped_v1_bytes), which tests changed and why
metadata:
  type: project
---

Settled 2026-11-28 fixing security review 2026-11-28 **L-26, L-27 (core part), I-17**; I-16
deliberately left alone. No format change, no `FORMAT_VERSION` bump, no fixture regenerated.
Extends [[record-extras-merge-decisions]] ("no v3 manifest ever vouches for a pre-3 key") to
"no open pre-3 vault ever holds one". Supersedes every statement there, in
[[v3-plaintext-binding-decisions]] and in [[forward-compat-decisions]] that a plain save of a
v1/v2 file keeps its plaintext unknown keys.

**Rule 1, canonical duplicate check (format.rs `MapReader`):** two map keys are the same
key when `written_key_bytes(k)` = `encode(canonicalize(k))` are equal (scalars skip the
clone). Applies to every `MapReader` map, every version. Invariant:
`parse(x)` ok => `parse(to_bytes(parse(x)))` ok and that output is a fixpoint; through the
vault `parse(serialize(unlock(x)))` ok. Nested *values* of unknown keys are never
duplicate-checked (they are not re-read through `MapReader`), so they cannot break re-parse.

**Rule 2, the at-unlock drop (vault.rs, unlock step 6):** `unlock_with_vault_key` (shared by
`unlock`, `unlock_with_kek`, `unlock_with_key`) verifies the file exactly as on disk, then for
`version < PLAINTEXT_BINDING_VERSION` calls `UnlockedVault::drop_unbound_plaintext_keys`:
`record_extras`, `manifest_extras`, `header.extras`, `header.kdf_extras`, `extras` of every
`Slot::Key`. `upgrade_format` calls the same helper (now a no-op for a vault from a file).
- KEPT: opaque slots (unknown slot KIND) verbatim and in position, every known key
  (`vault_id`, `created_at`, stamp keys), encrypted `ItemPlain`/field/attachment extras.
- `LockedVault` is never changed (summaries, `Freshness`, header as on disk).
- v3 files: untouched (all bound).
- Stamped pre-3 header: its kdf/slot unknown keys are inside the v1.1 digest; the drop
  changes the digest input while `(slots_modified_at, slots_device_id)` stays. Sound because
  the writer recomputes the digest from the header it writes, and a peer header in
  `merge_from` went through the same drop at its unlock (equal tuples keep ours; no
  `header_updated`). Measured: no write is ever requested because of planted keys (test
  mirrors vault-sync `merge_in`: merge theirs into ours, ours back into theirs).
- An old build that still holds the keys in memory keeps them (its slot bytes sort greater on
  the tie, or tie on kdf-only) and rewrites them on its own saves; a new build never writes a
  file just to remove them. No ping-pong.
- The merge gate (peer < 3: keys ignored; ours < 3 adopting v3: ours dropped) is now implied
  for any vault that came from unlock; kept as second line. Reachable only by planting on the
  struct: unit test `vault::tests::the_guards_behind_the_unlock_drop_hold_for_a_hand_built_
  pre_v3_vault`. Never remove the gate.
- Residual (reported, not fixed): an opaque slot in an UNSTAMPED pre-3 file can still carry
  ballast (L-27 shape) since opaque slots are kept; gone at `upgrade_format` / `remove_slot`.
- `header_extras_mut()` still lets a caller put header keys on a pre-3 vault after unlock
  (test hook; a key holder's own write).

**Rule 3, bounded error text (I-17):** `MAX_QUOTED_CHARS = 64`; `bounded(fmt::Arguments)`
stops the formatter after 64 chars and appends `…` (U+2026); `quoted(&dyn Debug)` for
plaintext values. Sites: duplicate map key, `kdf.alg`, `record.t`, and the ciborium error in
`decode_exact`. **Interpretation (mine, stricter):** maps inside the decrypted payload use
`MapReader::sealed`, whose duplicate message is `"<ctx>: duplicate map key"` with NO key
(payload content must not reach an error text); plaintext maps use `MapReader::new`.
A quoted map key is the `Debug` of the `Value` (`Text("kkk…`), so 64 counts `Text("` too.

**I-16 (header `created_at` of a pre-3 file passes into the v3 binding): nothing changed**,
by instruction. Options reported: zero it at upgrade (loses the honest value, nothing reads
it) or add a merge rule (needs 03 §5 / 01 §2 "never changes" amended).

**Test techniques (tests/common/mod.rs):**
- `rewrite_raw(bytes, |header_entries, body|)` / `plant_raw(bytes, RawSite, entries)`: edit
  below the structural layer, NO canonicalisation. The only way to put canonically-equal
  keys on disk (`rewrite` would sort them into an honest duplicate).
- `reseal(manifest_key, bytes, edit)`: `rewrite_with_key` for bytes that parse but do not
  open (planted v3); `rewrite_with_key` = `reseal(&manifest_key(bytes), ..)`.
- `file_with_record_keys(v, id, keys) -> Vec<u8>`; `with_record_keys` on a pre-3 vault now
  returns a vault WITHOUT the keys (it is a reopen). Pre-3 pairs with keys cannot be built
  through the API any more; assert on the planted FILE, then on the vault's save.
- Forward-compat tests that need plaintext unknown keys to survive must be version 3 +
  `rewrite_with_key` (`roundtrip::unknown_keys_survive_roundtrip`,
  `recently_deleted::delete_permanently_drops_record_extras`,
  `header_merge::opaque_slots_and_kdf_extras_travel_with_the_header` runs v3 and v1).
- Proptest generators must build the respelled key on purpose (`respelled`: reverse every
  nested map) or they never hit the L-26 shape; verified by reverting the check (fails 6/6
  from fresh seeds). `tests/pre_v3_unknown_keys.rs` (9 tests, 2 properties, default 64 cases).
- `record_keys_props`: v1 start files plant record keys by editing the saved bytes (the old
  loop of `with_record_keys` silently lost them once unlock dropped); invariant C now also
  requires zero unknown plaintext keys in any file saved below 3; fixpoint key equality is
  unconditional.
- NEVER run `cargo fmt -p vault-core` / `--all` (write mode) while other agents edit the
  tree: use `rustfmt --edition 2024 --config-path <root>/rustfmt.toml <my files>`.

**Downstream (not edited, reported):** `qa/spec-checks/tests/format.rs::
f14_forward_fixture_preserved` asserts header/kdf/slot/record/manifest unknown keys of
`v1-forward` survive unlock + serialize; fails by design. Specs to align: 01 §9 ("writers
preserve unknown keys they read" now holds for plaintext keys only from version 3 on), 01 §1
(duplicate = canonical), 01 §7 (bounded text), 02 unlock docs. Fuzz `vault_parse` should
assert: `parse(b)` ok => `parse(to_bytes)` ok and fixpoint; error text length bounded.

**Why:** a pre-3 file's plaintext keys are attacker-writable; kept in memory they made every
save fail (L-26) or grow the header past vault-sync's 16 KiB read cap (L-27).
**How to apply:** any new plaintext site must be added to `drop_unbound_plaintext_keys`, to
`RawSite` and to the five-site test helpers; any new map parsed from decrypted bytes uses
`MapReader::sealed`; any file value in an error goes through `quoted`/`bounded`.

## 2026-11-29 review follow-up (two fixes; SUPERSEDES the "opaque slots KEPT" lines and the
"Residual: opaque slot ballast" line above)

**Rule 1b, rewrite stability (format.rs `survives_rewrite`, enforced in `MapReader::finish`,
which now returns `Result<Extras, VaultError>`):** the leftovers of every `MapReader` map
(= every preserved unknown key/value, plaintext or decrypted, opaque-slot entries
included) must satisfy `encode(canonicalize(decode(w))) == w` for
`w = encode(canonicalize(Map(extras)))`; otherwise `Malformed("<ctx>: an unknown key or
value does not read back as written")` (no entry named: may be payload). **Choice (mine,
stated to the coordinator): reject, not normalise.** Normalising would verify a v3 digest
over a form the file does not carry (silent rewrite or misleading `Tampered`).
- Root cause: ciborium 0.2.2 `de/mod.rs` turns tag 2/3 into an integer only when the next
  header is `Bytes(Some(len))` with `len <= 16`; an INDEFINITE-length byte string (or > 16
  bytes) stays `Tag(2, Bytes)`. Our writer emits definite lengths, so `c2 5f 41 00 ff` ->
  `Tag(2,[0])` -> `c2 41 00` -> `Integer(0)` -> `00`. Also unstable: leading zeros in a
  9..16-byte bignum given indefinite (stripped on re-read), tag 3 over 16 x 0xff (our own
  output fails to decode, "integer too large"). Stable: NaN, bignum > 16 bytes, 65-bit
  bignum without leading zero.
- The check is the round trip itself, not a list of spellings. Whole-map check => the
  multiset of written key bytes is identical on re-read => the canonical duplicate check
  (Rule 1) gives the same answer => `to_bytes` output re-parses and is a fixpoint.
- Known keys are untouched by this (typed parse; `as_u64` already rejects a `Tag`).
- Also matters for DECRYPTED extras: an item extra that changes under our own save would
  make ours != disk copy at an equal stamp (restamp/write loop). Hence in `finish`, not
  only for plaintext maps.
- Zero cost for a map without unknown keys. Buffers are `Zeroizing`.

**Rule 2b, opaque slots:** `drop_unbound_plaintext_keys` also does
`header.slots.retain(key slots)` when `header.slots_modified_at.is_none()` (file below 3,
never stamped: no `header_digest`, so the slot set is unauthenticated), UNLESS no key slot
would remain (only reachable via `unlock_with_key` on a header holding only opaque slots:
keep them, the parser needs one slot and a save must parse). Stamped pre-3 header: opaque
slots are inside the v1.1 digest, kept verbatim and in position. v3: kept. `NoUsableSlot`
is decided on the `LockedVault` and is unchanged; after unlock the slot is simply absent
(`remove_slot(id)` -> `Malformed("no such slot")`, and `unlock_with_kek(id)` on the SAVED
file -> `Malformed`, no longer `NoUsableSlot`). A stamped peer header WITH an opaque slot
(an older build's first save of a planted file) is still adopted whole by the header merge:
by the coordinator's rule a stamp keeps opaque slots; `upgrade_format` drops them anyway.
- `v1-forward.vault` (unstamped, opaque slot by design): LockedVault still shows 2 slots;
  an unlocked vault and its save have 1. Fixture NOT regenerated.

**Test technique (replaces "splice an opaque slot into unstamped_bytes"):** that splice is
dropped at unlock now. To get an opaque slot an unlock keeps: `rewrite_with_key` on a
stamped file: `common::stamped_v1_bytes()` (= `unstamped_vault().serialize()`, stamp 1) or
a fresh v3 `new_vault().serialize()`. Two unstamped legacy devices with DIFFERENT slot sets
(legacy_header.rs): edit the password slot's unbound `created_at`
(`with_slot_created_at`), not an opaque slot.
- `common::RawFile { prefix, header, body }` with `read`, `plant(RawSite, entries)`,
  `to_bytes` (ciborium), `to_bytes_spelled(seed)`, `sealed_spelled(manifest_key, seed)`
  (seals the manifest over the file AS SPELLED, replacing only nonce/ct: the only way to
  put a non-canonical spelling under a valid v3 manifest); markers `wild(v)` (seeded
  spellings: indefinite strings/arrays/maps, non-minimal heads, integers as bignum tags
  over definite/indefinite bytes with leading zeros) and `verbatim(bytes)` (exact
  spelling); `spell(value, seed)`. `ciborium::Value` cannot express spellings, so property
  generators MUST plant `wild` entries and take a `seed`, or they never reach this class
  (verified: with `survives_rewrite` disabled 4 tests fail, properties from fresh seeds).
- Reviewer's probes (scratchpad, not committed) at 100k iterations: 0 rewrite rejections,
  0 non-fixpoints, 0 saves that do not reopen, longest error 120 chars.

**Changed expectations 2026-11-29:** fixtures.rs `v1_forward_plain_save_keeps_encrypted_keys_
and_drops_the_opaque_slot_and_plaintext_ones` (was `..keeps_the_opaque_slot..`),
`v1_forward_change_password_works_without_the_dropped_opaque_slot` (was
`v1_forward_opaque_slot_survives_change_password`; that property moved into
forward_compat `opaque_slots_survive_slot_management_and_keep_order`, now on stamped v1 +
v3); forward_compat.rs four tests moved from unstamped splice to key-holder writer (v1
stamped and v3); header_merge.rs `opaque_slots_and_kdf_extras_travel_with_the_header` v1
case is stamped v1; legacy_header.rs two tests use an edited `created_at` and a new test
`an_opaque_slot_planted_in_a_legacy_file_is_not_held_saved_or_adopted`; v3_binding.rs
`v1_forward_stays_v1...` asserts 1 slot after a plain save.

**Downstream that breaks by design (not edited):** qa/spec-checks `format::
f14_forward_fixture_preserved`, `format::f15_slot_kinds` (opaque slot spliced into
v1-empty expected back in position), `upgrade::u01_upgrade_drops_non_password_slots`
(setup expects the spliced `hwkey` slot before the upgrade). Specs to align: 01 §2 "kept
as an opaque slot ... preserved verbatim" (now: unless the header is below 3 and
unstamped), 01 §1/§9 (unknown entries must survive a rewrite).

## 2026-11-29 parse bounds (security review L-28 + review warning on `survives_rewrite` cost)

Parsing uses no key, so its cost is bounded BEFORE any `ciborium::Value` is built, by an
allocation-free walk over CBOR heads: `format.rs` private `mod scan` (`Scanner`, `Site`
{Header, Kdf, Slot, Record}). `ciborium` necessarily builds the whole tree of what it is
handed (about 32 bytes per item, input can be 1 byte per item), so: header checked then
decoded as one item; **body decoded one record at a time** from the extent the walk found
(`decode_exact` refuses trailing bytes, so walk/decoder disagreement can only be `Malformed`).
Caps (all `pub const` in `vault_core::format`, all `Malformed`, messages fixed text + numbers):
- `MAX_HEADER_LEN = 1 MiB` (largest real header: 200 enclave slots = about 29 KiB, a slot is
  144 bytes). `header_len` past EOF is still `Truncated` (checked first).
- header map and body array must be definite-length (`"header: indefinite-length map"`,
  `"body: indefinite-length array"`); indefinite maps/arrays further in are still read.
- `MIN_RECORD_LEN = 64`: declared records <= bytes after the array head / 64. Smallest
  record that can pass AEAD = empty vault's manifest record = 65 bytes (pinned in a test);
  item record = 77 bytes + ct. Message `"body: N records declared in M bytes"`.
- unknown entries per plaintext map: `MAX_UNKNOWN_BYTES = 64 KiB` (as encoded on disk),
  `MAX_UNKNOWN_ITEMS = 4096` (wire items; a tag and its content are two; chunks are not
  items), `MAX_UNKNOWN_DEPTH = 16` (arrays, maps AND tags each a level: stricter reading).
- `MAX_UNKNOWN_ITEMS_PER_FILE = 1 << 20` (my addition: per-map caps do not bound a file of
  many maps; 14k records x 4096 one-byte items decoded to gigabytes).
- **What counts as unknown:** every entry EXCEPT one whose key is a known name of that map
  AND whose value holds no array/map (tags allowed: a bignum). Known names: header
  {vault_id, created_at, slots_modified_at, slots_device_id} + `kdf` (walked as Kdf) +
  `slots` (array; map elements walked as Slot, non-map elements counted together); kdf
  {alg, m_cost, t_cost, p_cost, salt}; slot {id, kind, nonce, wrapped_key, created_at} (also
  for an opaque slot); record {t, id, modified_at, nonce, ct}. A known key holding a
  container is counted (so `ct: [0; 57M]` dies in the walk). Key names are matched whatever
  their spelling (indefinite-length text chunks are joined, <= 24 bytes).
- The walk follows the DECODER, not the RFC: ciborium reads an indefinite chunk inside an
  indefinite string (nested run), so `Scanner::string` does too. Unit test
  `the_pre_scan_reads_the_same_extents_as_the_decoder` pins extent agreement per head kind.
- **Decrypted maps (ItemPlain etc.) are NOT capped** (authenticated; a cap would let a newer
  build's larger item lock this build out of the vault). The round-trip rule still applies
  there (an entry changing under our own save would loop merges).
- Memory tweaks: `MapReader::finish` does `shrink_to_fit` (each record used to retain the
  320-byte buffer of its 5 entries); `items` is `Vec::with_capacity(declared)` (bounded by
  the count rule).
- Measured (release, 57 MiB files): reviewer's three shapes 2.0 s/2,048 MiB, 6.2 s/5,126 MiB,
  4.6 s/2,677 MiB -> all 0.00 s, 0 MiB. Mine: `ct` as array of 57M items 2.27 s/3,072 MiB ->
  0.00 s; 7,382 records x 2000 unknown entries 6.46 s/924 MiB -> rejected 0.29 s/33 MiB;
  635,838 valid-shaped 94-byte records (ACCEPTED, cannot be refused) 0.76 s/504 MiB ->
  0.9 s/69 MiB; one ct in 28M one-byte chunks (accepted) 0.43 -> 0.73 s, 48 MiB.
- Tests: `tests/parse_bounds.rs` (9; every cap at its edge, hostile shapes scaled down and
  asserted by the walk-only message, 200-slot header, respelled known keys, uncapped
  payload). Properties in `pre_v3_unknown_keys.rs` now whitelist rejection reasons
  (`is_expected_rejection`: duplicate, not-read-back, ciborium "integer too large"), which
  makes them a differential test of the walk (a mis-read float width fails them).
- `parser.rs` I-17 test: duplicate keys are 30,000 chars (two fit under 64 KiB); megabytes of
  key are now the header-length rejection.
- Scratch probe with allocator counter: build shapes like `cost2.rs` (not committed).

