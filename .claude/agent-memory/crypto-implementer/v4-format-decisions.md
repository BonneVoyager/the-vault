---
name: v4-format-decisions
description: 2026-11-29/30 FORMAT_VERSION 4 in vault-core — record_hash in the manifest entry (M-06), key_epoch header key + rotation ratchet in the header merge, local_state_tag HKDF output (L-39); entry shapes by version, check order, strict key_epoch spelling, upgrade 3->4, fixtures, test helpers, expectations that changed
metadata:
  type: project
---

Settled 2026-11-29 (spec date 2026-11-30) for security review 2026-11-28 **M-06**, the W6
"rotation is LWW" note and **L-39**. Three parts, done in order: A record binding, B key
epoch, C local state tag. Supersedes the "FORMAT_VERSION = 3" statements in
[[v3-plaintext-binding-decisions]], the 4-tuple in [[header-merge-decisions]] and the "Not a
ratchet" paragraph of [[rotate-reseal-decisions]] (still true below version 4).

**Constants (format.rs):** `FORMAT_VERSION = 4`, `PLAINTEXT_BINDING_VERSION = 3` (unchanged),
`RECORD_HASH_VERSION = 4`, `KEY_EPOCH_VERSION = 4`, `pub(crate) KEY_EPOCH = "key_epoch"`.

**A. Manifest entry (byte-exact):** `record_hash = SHA-256(nonce(24) || ct)` over the record
as stored; `format::record_hash(version, &nonce, &ct) -> Option` (Some iff version >= 4).
`ManifestEntry { id, modified_at, record_hash: Option, extras_digest: Option }`. Shapes:
v1/v2 `[id, ma]`; v3 `[id, ma]` | `[id, ma, extras_digest]`; v4 `[id, ma, record_hash]` |
`[id, ma, record_hash, extras_digest]`. AADs unchanged (v4 manifest AAD = the 86-byte v3
layout with the version in it). `encode_manifest_entries` writes whatever Options are Some;
`decode_manifest_for(version, plain)` is the version-aware reader; `decode_manifest(plain)`
is KEPT with its old signature = the pre-4 shapes (fuzz/fuzz_targets/inner_payload.rs and
fuzz seed call it and `encode_manifest`; the fuzz crate does not cover the v4 decoder until
someone points it at `decode_manifest_for`).
- **Ambiguity:** a 3-element entry with 32 bytes in third place is a v3 digest AND a v4
  hash. The file's version decides; safe because every AAD binds the version (relabelled
  file = `WrongPassword` on password and key paths). A key holder writing the other
  version's meaning: v4 file with a v3-shaped entry -> `Tampered(Manifest)` (digest read as
  hash); v3 file with a hash in third place -> `Tampered(Item(id))` (hash read as digest).
- **Malformed:** v4 entry with 2 elements; 4 elements below 4 (at decode); 3 elements below
  3 (still in the unlock check, after the pair compare, as before).
- **Unlock order:** items (Item(id)) -> manifest tag -> pair compare (Manifest) -> ALL record
  hashes (Manifest) -> extras digests (Item(id), first in id order). Consequence: on v4 a
  whole record swapped for another authentic record of the same pair is `Manifest` even when
  the two differ only in record-level keys (on v3 that splice is `Item(id)`); editing only
  the keys of a record in place stays `Item(id)` on both.
- Plain `!=` on the hash: both inputs are public file bytes.
- `serialize` keeps the vault's version and its entry shape; `upgrade_format` goes to 4 from
  anything older (from 3: only non-password slots dropped, plus the `key_epoch` corner below).

**B. key_epoch:** `Header.key_epoch: u64` (pub field; no Header literals exist outside
vault-core). Read/written only at version >= 4; absent = 0; 0 written as absent.
- **Strict spelling (my reading of "writers omit it while it is 0"):** in a v4 header an
  explicit `"key_epoch": 0` is `Malformed`, as is null/text/negative/float. Reason: the
  digest hashes the re-encoded header, so a second spelling of 0 would be unbound plaintext.
- Below 4 the key is not taken from the map: it stays in `Header.extras` (dropped at unlock
  below 3, preserved + digest-bound at 3), never interpreted, never touched by a rotation,
  no say in the merge.
- **Writer guard:** `Header::to_value` at version >= 4 never emits an `extras` entry named
  `key_epoch` (known key owns the name even when 0/omitted). `upgrade_format` from < 4 sets
  epoch 0 and removes such an entry from memory: the ONE unknown key a v3 vault loses in an
  upgrade (spec says "from 3 nothing is dropped beyond the slots"; reported).
- **Pre-scan (changed 2026-11-29, review W3):** `key_epoch` IS a known scalar in
  `scan::Site::Header` for every version. My first choice (not listed, so it counted as an
  unknown entry) was a bug: a v4 header at the 4096-item or 64 KiB cap saved an unparseable
  file after its first rotation. Rule: every key `Header::to_value` can ever write must be in
  the scan's known list, version or not. Cost: a `key_epoch` scalar in a pre-4 file is
  bounded by the header cap only.
- **Increment:** only in `commit_rotation` (shared by `rotate_vault_key`,
  `change_password_and_rotate`, `replace_attachment_refs_and_rotate`), `saturating_add(1)`.
  `change_password`, slot add/remove, `upgrade_format` never move it.
- **A rotation below version 4 is also the upgrade (review W1, 2026-11-29):**
  `stage_rotation` wraps the slots for `FORMAT_VERSION` when the vault is below
  `KEY_EPOCH_VERSION` (and carries slot extras only from version >= 3); `Rotation` has a
  `format_version`; `commit_rotation` calls `enter_version(version)` first (the drops of
  `upgrade_format`, shared: pre-3 unknown keys, the `key_epoch` extra, then the version),
  then counts. Result (4, epoch 1), one header stamp, all-or-nothing. Argon2 runs unchanged:
  `rotate_vault_key` 1, `change_password_and_rotate` 2, `replace_attachment_refs_and_rotate`
  1 or 2, at v3 and at v4 alike (the upgrade re-wraps under the KEK already derived). Why:
  a rotation left at (3, 0) lost to a stale pre-rotation copy that ran `upgrade_format`
  later with the OLD password. Residual (pinned, not fixable): a rotation made by an OLDER
  build stays at epoch 0 and still loses that way; remedy = rotate once more when every
  device is on v4.
- **What the epoch is NOT (review W2):** a count authenticated only by its own file's key,
  not a causal order. Protects against honest stale devices only. A holder of the old
  password + an old file can mint any epoch/stamp (`u64::MAX` both: then device id, then
  slot bytes decide, and no later rotation can advance); a device on the old key adopts it
  silently, the rotated device only if a user unlocks it with the old password.
  `LockedVault::header().key_epoch` is unauthenticated. Docs say so; never write "ratchet
  that can never be beaten" again.
- **Merge tuple:** `(format_version, key_epoch, slots_stamp, slots_device_id,
  slots_canonical_bytes)`; adoption copies `key_epoch` with the header and key. Unstamped
  peer rule unchanged. `UnlockedVault::key_epoch()` returns `header.key_epoch` (invariant:
  0 below 4).

**C. local_state_tag:** `Keys.local_state_tag: Key32` =
`hkdf_subkey(vault_key, vault_id, b"vault/local-state/v1")`, derived in
`Keys::from_vault_key` beside the three subkeys (so every rotation and every key-adopting
merge re-derives it). `UnlockedVault::local_state_tag() -> [u8; 32]` returns a copy. Not a
key; documented as never to be used as one. Pinned vector in crypto.rs unit test for key
`[0x42; 32]`, id `00112233-4455-6677-8899-aabbccddeeff`:
`07f348f7...4a78e0a0` (from Python hmac/hashlib, not from this crate).

**Fixtures:** `v4-basic.vault` (items 0x17 login with fields 0x31-0x33, 0x18 note 0x34,
V4_AT = T0+140), `v4-meta.vault` (item 0x19, fields 0x35/0x36, T0+150; unknown keys at all 8
sites incl. an opaque slot FIRST, plaintext ones written by `common::rewrite_with_key`; no
legacy `kind`), `v4-epoch.vault` (item 0x1A field 0x37 at T0+160; rotate at T0+170, then
`change_password_and_rotate(pw, pw, salt [0xE4; 32])` at T0+180 -> `key_epoch: 2`). The
third is NOT named in 01 §4/§9 (reported). `regenerate_v3_basic_fixture` is now historical
(`v3_regenerators_are_historical`). `every_fixture_in_the_directory_opens` wants >= 16, one
per version 1..=FORMAT_VERSION, and checks record hashes iff version 4. fixtures.rs now has
`mod common;` (qualified use only: it keeps its own `pw`/`device`/`rewrite`).

**More test helpers (2026-11-29, review follow-up):** `common::rotated_by_an_older_build(
bytes, old, new, kdf, stamp, device)` = a pre-4 build's rotation written with RustCrypto
directly (the ONLY way to a rotated vault below version 4 now; the two
`below_version_4_...` LWW tests use it). Invariant test to keep green:
`parse_bounds::every_header_mutation_of_a_vault_at_the_caps_saves_a_file_that_parses`.
**Slot cap (2026-11-29, second re-review):** `format::MAX_SLOTS = 256`, all kinds together;
more is `Malformed("header.slots: more than 256 slots")` in every version, checked in the
pre-scan (`scan::slots`, stops at the 257th element) and again in `Header::from_value`.
Why: my first residual pin claimed "key holder only" and was WRONG: an unstamped pre-3 file
let anyone add ~7,400 garbage `password` slots (known kind, kept by every unlock) up to the
1 MiB header cap, and the first save/upgrade/rotation then wrote an unparseable header.
With the cap a vault opened by password/KEK from an unauthenticated file holds <= 256
known-kind slots and nothing unknown: max header of known keys = 38,372 bytes (slot 149).
Slot adds: `try_add_enclave_slot[_with_created_at]` (NEW, additive) return that `Malformed`
at 256 and change nothing; `add_enclave_slot[_with_created_at]` have no error channel and
PANIC at the cap (documented, like the mis-sized KEK) — the app should move to `try_`.
(Both residuals below were CLOSED the same day by the margin rule, next paragraph.)
Residuals as first pinned: (1) a header a KEY HOLDER left
within ~200 bytes of the cap (unknown keys / opaque slots in v3+, or opaque slots in a
stamped pre-3 header); (2) an unstamped pre-3 header of ONLY opaque slots, opened via
`unlock_with_key` and saved as is (+42 over). A margin rule (unknown header bytes <= cap -
64 KiB) would close both; owner's decision, it narrows what parses. Lesson: before calling
a residual "key holder only", enumerate what an UNSTAMPED pre-3 file lets anyone write and
which of it survives the unlock (known-kind slots do).

**Header margin (2026-11-29, third re-review; closes both header-length residuals):**
`HEADER_KNOWN_RESERVE = 64 KiB`, `MAX_HEADER_FOREIGN_BYTES = MAX_HEADER_LEN - reserve =
983,040`. The pre-scan sums, over the header map, the kdf map and every `slots` element:
unknown-key entries, known-key entries holding a container, known-key entries LONGER than
the longest this build writes for that key (`Known::Scalar(max_entry_len)` table in
`scan::Site::known`; pinned to the writer by a unit test), and non-map `slots` elements;
more than the limit = `Malformed("header: N bytes of unknown content, more than the
983040 this build reads")`. An opaque slot therefore counts all but its `id` and whichever
of kind/nonce/wrapped_key/created_at are at known sizes. Not counted: heads, the keys
`kdf`/`slots`, known entries at known sizes (max 40,442 bytes with 9-byte heads;
`MAX_HEADER_KNOWN_BYTES`, const-asserted <= reserve). Proof shape: len' = counted' +
known' <= 983,040 + 40,442; counted content is never added by a call (merge adoption
replaces it with the peer's, which passed the same bound) and never grows on rewrite.
**Rewrite-stability gotcha found on the way:** a canonical rewrite CAN be longer than the
spelling: an indefinite-length array/map costs 2 bytes of framing, a definite head 3 from
256 elements and 5 from 65,536. `Count.grown` charges that gain (`definite_head_gain`), for
the margin AND for the 64 KiB per-map cap (which had the same latent hole). Strings, ints,
floats and tags never grow. The longest header that parses is now 1,023,482 bytes; the
1 MiB length cap is only the cheap first check. Old test
`a_header_of_exactly_the_cap_parses_and_one_byte_more_is_malformed` ->
`a_header_of_unknown_content_parses_up_to_the_margin_and_not_at_the_length_cap`. Test
trick: 15 opaque slots of kind `pad` at the per-map byte cap are exactly the margin
(15 x 65,536); kind strings of >= 9 chars count, so use a short kind.

**Test helpers (tests/common):** `v3_vault()` = v3-basic fixture unlocked as `device()` (the
ONLY way to a version 3 vault now: `create` makes 4, nothing downgrades; note its two items
sit at T0+120, ahead of small test clocks); `relabel(bytes, version)`;
`reseal_entries(bytes, |entries| ..)` (key holder seals a manifest with entries of the
caller's choosing); `vault_key_with(bytes, password)`, `hkdf_of(key, id, info)`;
`manifest_key` is built on those. merge_props: `hashed_base(version)` + `open_hashed` (enclave
slot under `base_kek`, no Argon2), `two_merges`, `splices`.

**Expectations that changed (tests kept, retargeted):**
- every "fresh vault is version 3" assertion -> `FORMAT_VERSION`;
- `v3_binding.rs`: tamper tests now run on fresh (v4) AND a v3 file saved by this build
  (`saved_v3_bytes`); a v3 vault's `upgrade_format` is no longer a no-op;
  relabel-above-current is `FORMAT_VERSION + 1` (4 is supported now);
- `record_extras_merge.rs` (g): `Item(id)` on genuine v3 files, `Manifest` on v4;
  its `v3()` helper yields version 4 vaults now (gate constant unchanged);
- W6 pair: `rotate_with_password.rs::below_version_4_a_pre_rotation_header_...` (v3) +
  `from_version_4_a_pre_rotation_header_with_a_later_stamp_loses_to_the_rotated_one`;
  `header_merge.rs::below_version_4_a_later_local_password_change_beats_remote_rotation`
  (v3) + `from_version_4_a_remote_rotation_beats_a_later_local_password_change`.

**Test gotchas:** `new_vault()`'s header stamp is T1 = 1_700_000_000_000, so a slot change
"at T1" stamps T1+1 and two such changes tie; use T1+10 / T1+20. "One key on both devices"
without the `sync` feature: put all of B's records into A's file, expect
`Tampered(Manifest)` (records authenticate, hashes differ); differing keys give `Item(id)`.
The two-merge law fails immediately on v3 with random scripts (measured: 0 successes before
the first counter-example), so it has teeth; `the_two_merge_law_has_teeth_on_version_3`
pins that with the reviewer's script.

**Downstream at the time of the bump (not fixed by me, reported 2026-11-29):**
`cargo build --workspace` and nextest over vault-core/vault-sync/vault-cli were green (those
crates use `FORMAT_VERSION` generically). `qa/spec-checks` (own workspace, own target dir)
failed 83 of 397, in four classes: its independent opener (`src/lib.rs:264`) reads a v4
entry's third element as the v3 extras digest (33); its `empty_base(2|3)` helper
(`src/lib.rs:942`) can no longer make an older base (16); literal "version 3" assertions
(about 20); tests that fabricate a "newer build's file" as version 4 (about 13). One is a
real semantic change, by design: `format::f06` expects a manifest record taken from another
`serialize` of the same state to open; on v4 it is `Tampered(Manifest)`. vault-app tests and
the fuzz crate were not built (fuzz should compile unchanged: `decode_manifest`,
`encode_manifest` kept).

**Process gotcha:** a proptest that fails under a deliberately mutated source appends a seed
to the TRACKED `tests/merge_props.proptest-regressions`. After mutation checks, look at
`git diff -- '*.proptest-regressions'` and take the stray line out again.

**Why:** M-06 (two concurrent merges of different versions both stamp `max + 1` over
different content; either record opened in the other's file), W6 (a later slot change on a
stale device undid a rotation), L-39 (app state keyed by the plaintext vault id).
**How to apply:** any new plaintext or entry element goes through the version-aware helpers
(`record_hash`, `item_record_digest`, `decode_manifest_for`); never read a manifest without
the file's version; a new rotation entry point must end in `commit_rotation`; never add a
second spelling for a known header key in a digest-bound version; anything derived from the
vault key gets its own HKDF label in `Keys::from_vault_key`.
