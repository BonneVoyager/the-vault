---
name: format-5-decisions
description: Format 5 build (owner go 2026-12-15) — FORMAT_VERSION stays 4 until the format 5 merge and write rules exist, gate constant VALUE_ID_VERSION = 5, slice plan and order, opaque Rev newtype, the readings accepted for codec / derivation / clamp / legacy markers, independent UUIDv5 vectors, slices 1 (types), 2 (payload codec: encode_item_plain_for, total write order, reserved names) 3 (lineage::normalize on read: clamps, one per rev, ten per field, entries under a marker dropped) 4 (Rev::for_value / for_entry, enter_format_5, legacy stamp match, encoder backstop) and 5 (upgrade_format_to, parse_up_to, the interim guard format_4_rules_only) as built, a STATE OF THE TREE paragraph for whoever starts the write-rule slices, the settled None-rev rule, the W5 must-do list before any file exists at 5, the size_of-based import budget that the new members moved
metadata:
  type: project
---

Design: `docs/format-5-design.md` (revision 3, owner-approved; the text wins over the
scratch prototype). Go to build: 2026-12-15. Supersedes nothing in [[v4-format-decisions]];
the format 4 history rules are frozen ([[l58-l63-decisions]], [[history-ancestor-decisions]]).

## Interim safety: option (a), accepted by the orchestrator 2026-12-15

`FORMAT_VERSION` stays 4 through package 1, the write rules and package 2. Format 5 code
is written against `format::VALUE_ID_VERSION = 5` (pub, named so nobody takes it for the
version this build reads or writes).
**Why:** `FORMAT_VERSION` is three things at once: the newest version `VaultFile::parse`
accepts, what `create` makes, and what `upgrade_format` / a below-4 rotation move to. The
app runs `upgrade_format` on the next password unlock (`vault-app/src/state.rs`,
`upgrade_format`), so a bump would move the owner's real vault to 5 at once, written by
format 4 rules (no `rev`) and merged by the format 4 merge.
**How to apply:** until the bump slice, nothing in production may create, parse, upgrade to
or merge a version 5 file. File-level tests of 5 live under `src/` as `#[cfg(test)]`
modules and go through crate-private explicit-version entry points (`parse_up_to`,
`upgrade_format_to`); never a cargo feature, never a public hook. `merge_from`,
`restore_content_from` and the fallible mutators refuse a vault at 5 with
`UnsupportedVersion(5)` until their format 5 rules land.

## Slice plan (each <= ~400 lines of diff)

1. Types (DONE 2026-12-15, see below). 2. Codec for 5. 3. Read normalisation at 5 (normal
forms of `prior`, markers, history; clamp). 4. Derivation and item conversion. 5. Upgrade
path behind the explicit version + the refusal guards. Then the vault-core WRITE RULES
(moved from package 3 to before package 2: the merge laws can only be property-tested on
states real version 5 writes produce; two slices), then package 2 (merge, restore). Last:
"A" a `v4-empty.vault` fixture + `common::v4_vault()` and the format 4 suites retargeted to
it, which MUST be generated before the bump (afterwards nothing creates a version 4 vault;
lesson of `v3_vault()`); "B" the bump with `v5-basic`, `v5-history`, `v5-meta`.

## Readings accepted (orchestrator 2026-12-15; the owner can overrule)

- **`Rev`** (`item.rs`): opaque newtype over `Zeroizing<[u8; 16]>`; `Clone`, `Eq`, `Ord`
  and `Hash` by the 16 bytes; `Debug` prints `Rev([REDACTED])`; no `Display`; `random()`
  (v4 UUID bits from `OsRng`), `from_bytes` (pub), `as_bytes` (pub(crate): codec and
  derivation only). A derived rev is a hash of a secret value (a PIN is guessable from it),
  hence the project's secret rule. `Option<Rev>` on `Field` and `HistoryEntry`: `None` only
  below 5 and on a caller-built value no vault has taken.
- **Key order** is canonical CBOR, no choice. Field: `id, rev, icon, kind, name, prior,
  value, section, modified_at`. Entry: `rev, value, field_id, replaced_at`. Marker: `rev,
  removed_at`. `removed_history_ids` sorts between `removed_attachments` and
  `favorite_modified_at`. Array orders: history newest first by (`replaced_at`, rev),
  markers by (`removed_at`, rev), `prior` by (stamp, rev) as the design says.
- **"Required in version 5":** a version 5 field or entry without `rev`, with null, or not
  16 bytes is `Malformed` (the version 2 `id` precedent). No derivation at 5.
- **Below 5 the names are not interpreted:** `rev` / `prior` in a field stay in
  `Field.extras`, nothing writes them at 4; the move to 5 drops extras named `rev`, `prior`
  and an item extra named `removed_history_ids` (the `key_epoch` precedent).
  `encode_item_plain(item)` stays the pre-5 shape (fuzz crate, frozen merge tie-break); a
  versioned encoder is added beside it.
- **Derivation is not in the decoder.** A version 4 vault that stays 4 keeps its exact
  bytes. Derive + clamp run when an item ENTERS format 5 (upgrade; merge and restore with a
  format 5 side). Order: derive from STORED stamps, apply legacy markers, clamp
  `replaced_at <= item.modified_at`, normal form. The version 5 decoder only clamps and
  normalises.
- **Normalise, not refuse:** wrong types are `Malformed`; an unsorted or over-long `prior`,
  a duplicate rev, the field's own rev in `prior` are normalised on read.
- **Legacy `removed_history`:** stays `Vec<Millis>`, written back unchanged; a match is
  recomputed on demand (entry rev == history-form id of (namespace, stamp, value)), only
  for derived revs (UUID version nibble 5).
- **No size check in core:** vault-sync's `MAX_VAULT_FILE_SIZE` refuses the save.
- **Parked for the write-rule slices:** what the stamp-keyed `remove_history_entry` does at
  5; `insert` must not trust revs a caller carries in (the app's `as_new_item` copies
  fields whole with `..f`); `Item::has_content` and `strip_tombstone` must learn
  `removed_history_ids` TOGETHER (slice 1 touched neither).

## Hashed names and vectors (independent: Python `hashlib`, not this crate)

Field form: UUIDv5(ns = field id, `"v"` || value). History form: UUIDv5(ns = field id, or
the item id when the entry has none, `"h"` || `replaced_at` u64 big-endian || value). Value
= exact UTF-8 of the stored text, no normalisation. The prototype used `"f"`; the text wins.
Field id `00112233-4455-6677-8899-aabbccddeeff`, item id
`0f0e0d0c-0b0a-0908-0706-050403020100`, value `correct horse é🔑` (UTF-8 hex
`636f727265637420686f72736520c3a9f09f9491`), stamp 1700000000123:
- field form `4ade3634-7b38-540d-a111-1a3c4f5e8233`; empty value `fe98477a-53e5-5abe-a68a-32c03f20d7e3`
- history form, field ns `14cfbf8d-90d8-516d-8aea-5469d742b86b`; item ns `67dac1b4-17c8-5158-bacc-504b996ef4cf`
- history form, stamp 0, empty value `3c01e728-f8ce-5297-959d-e31943476971`; stamp `u64::MAX` `5c360611-3fb1-5c15-af8d-021181600ce8`

## Slice 1 as built (2026-12-15, uncommitted at the time of writing)

`Rev`, `HistoryTombstone { rev, removed_at }`, `Field.rev` / `Field.prior: Vec<(Rev,
Millis)>`, `HistoryEntry.rev` + `HistoryEntry::new(value, replaced_at, field_id)`,
`Item.removed_history_ids`, `vault::LINEAGE_CAP = 32`, `format::VALUE_ID_VERSION = 5`.
Nothing reads or writes the new members; every literal site got `rev: None`.
Downstream literal sites: only `HistoryEntry` (11 in vault-app test code, 1 in
`qa/spec-checks`); every `Field` literal downstream uses `..` and no `Item` literal exists.

**Trap found: the import budget is charged by struct size.** `import.rs` `ITEM_OVERHEAD`,
`FIELD_OVERHEAD`, `HISTORY_OVERHEAD` are `size_of::<T>() + n` (02: "close to its size in
memory"). The new members grew `Item` 456 -> 480, `Field` 176 -> 216, `HistoryEntry` 56 ->
72, so a CSV of two-field rows stops at 57,220 rows instead of 62,787 (02 says "near
63 000"); 100,000 title-only rows still import. The ledger check
`qa/spec-checks/tests/caps_1127.rs::ib01_csv_budget_charges_per_element` predicts the
cutoff from the public struct sizes with a 58,000..=68,000 window and fails on its own
"the struct sizes changed, update the check". **Outcome (orchestrator, 2026-12-15):** the
new cutoff is accepted; 02, `tests/csv.rs` and the ledger now say "near 57 000", ledger
window 52,000..=62,000.
**How to apply:** any new member on `Item`, `Field` or `HistoryEntry` changes what an
import accepts. Do NOT grow those three structs again in a later slice without telling the
orchestrator first (the same ledger check moves); measure the sizes before calling a type
change "no behaviour change".

## Slice 2 as built (2026-12-15): the item payload codec at 5 (`format.rs`)

- `pub fn encode_item_plain_for(format_version, item)`; `encode_item_plain(item)` kept,
  = the payload below 5 (`PRE_VALUE_ID = VALUE_ID_VERSION - 1`), still what the fuzz crate
  and the frozen merge's tie-breaks (`field_canonical_bytes`, `item_winner`) call.
  `serialize`, `measure` and `serialized_len_with` pass the vault's version.
  `decode_item_plain` keeps its signature. `FORMAT_VERSION` 4, `parse` refuses 5.
- **Write order is the encoder's at 5** (orchestrator: "newest first by (stamp, rev) on
  write"): `newest_first` sorts `history`, `prior` and `removed_history_ids` whatever
  order memory holds; below 5 `history` is written in memory order as before. Slice 3's
  read normalisation must produce the same order or a round trip is not a fixpoint.
- **Reserved names at 5** (`build_map_reserving`): an extra named `rev` or `prior` on a
  field, or `removed_history_ids` on the item, is never written at 5, even when the member
  itself is not written (empty `prior`). Otherwise an item read at 4 (where the names stay
  extras) and written at 5 would have its unknown `prior` read back as lineage. The
  `key_epoch` writer guard, same idea. Below 5 they are written verbatim.
- Decoder at 5: `rev` via `MapReader::required` + `as_rev` (wipes its buffer; message is
  `"{what}: expected 16 bytes, got N"`, never a byte); `prior` and `removed_history_ids`
  absent or null = empty; a pair of any length but 2 is `field.prior[]: expected [rev,
  stamp]`; marker context name `removed_history_id`; unknown keys of a marker and of a
  history entry are dropped (no extras slot). No normalisation, no clamp, any length.
- **`rev: None` at 5, SETTLED 2026-12-15** (my proposal + the reviewer's three
  conditions; for slices 4/5 and the write-rule slices). Today the encoder writes such a
  field or entry WITHOUT the key and the decoder refuses it. To build: (1) ids are assigned
  where an item ENTERS a version 5 vault, so memory and file agree; the encoder's
  derivation is only a backstop with a `debug_assert`; (2) the history-form fallback must
  never see a CLAMPED stamp (derive from the stored stamp, or not at all); (3) a test walks
  every mutator at 5 and asserts no `None` afterwards. Slice 4 (N2): derive into a
  `Zeroizing` buffer, never through a `Uuid` temporary.
- Tests `tests/v5_codec.rs` (payload level, public API only; a `Rev` is compared with
  `Rev::from_bytes`, its bytes are not readable from a test): full payload pinned as hex
  from an independent Python canonical-CBOR encoder (the script is not in the repo; the
  item is `sample()`, 582 bytes); 21 refused shapes as a `(message, dotted path,
  replacement)` table under `#[rustfmt::skip]` (first use in the repo: rustfmt splits any
  tuple wider than 60 columns over five lines); names as extras at 4 and reserved at 5.
  Five source mutants (each reservation, the sort, the version gate on read and on write)
  each fail a test.
- Size: +407/-21 against a ~350 target. Docs and the 14-line hex are a third of it.

## Review of slices 1-2 (2026-12-15: ship with warnings) and the fix batch

- **Write order is total (W2):** `format::history_order_key` = `(replaced_at, rev,
  field_id, value)`, greatest first; `prior` by `(stamp, rev)`, markers by `(removed_at,
  rev)`. `newest_first` is generic over the key. Anything that picks one of several
  elements (dedupe) must pick by this key, NEVER by position.
- Pinned sample (`tests/v5_codec.rs`, 690 bytes) now has a stamp tie in the history and
  two stamps + a tie in the markers; hex again from the independent Python encoder.
- Fuzz `inner_payload` runs `1..=FORMAT_VERSION.max(VALUE_ID_VERSION)` and asserts that
  what decodes re-encodes (`encode_item_plain_for`) to bytes that decode to the same bytes;
  the seeder writes a `-v5` payload per fixture item (placeholder ids), else the fuzzer
  never gets past the first `missing key "rev"`.
- Clippy: `sort_by(|a, b| key(b).cmp(&key(a)))` over an owned generic key is refused
  (`unnecessary_sort_by`); use `sort_by_key(|x| Reverse(key(x)))`. A comparator over
  borrowed tuples (`(b.1, &b.0).cmp(..)`) is fine.
- A `Rev` is NOT hidden from in-process code (`Hash`, `Ord`, the public encoder); the doc
  now only promises: never printed, logged or exported by accident.

**W5: MUST be done before any file exists at 5** (write-rule slices / bump):
- `strip_tombstone` and `Item::has_content` learn `removed_history_ids` TOGETHER (a
  permanently deleted item would otherwise keep markers that are hashes of the deleted
  secret);
- the format 5 `item_eq` / `same_record` compare `rev`, `prior` and the markers;
- a format 5 tie-break needs its own canonical bytes (`field_canonical_bytes` is the
  pre-5 shape and cannot see `rev`; design: "computed without `prior`");
- `tests/common/mod.rs` (`reseal_item` and its neighbour) and the fuzz crate's hand-sealing
  targets call `encode_item_plain`: they must seal with the file's version.

## Slice 3 as built (2026-12-15): `src/vault/lineage.rs`, the normal form

`lineage::normalize(item)` (pub(crate); the three parts are private until the merge needs
them), called by `decode_item_plain` at `>= VALUE_ID_VERSION`; slice 4's item conversion
must end in it. A function of content only, idempotent.
- `prior`: clamp stamps to the FIELD's `modified_at`, one pair per rev (greatest stamp),
  own rev removed, newest first, `LINEAGE_CAP`.
- markers: clamp `removed_at` to the ITEM's `modified_at`, one per rev (greatest), newest
  first. **No cap on read**: the cap max(64, ...) drops only markers "neither side holds",
  a merge rule.
- history, in this order: clamp `replaced_at` to the item's `modified_at`; drop entries
  whose rev is under an id marker of the item; one entry per rev (first by
  `history_order_key`); `HISTORY_CAP` per live field, entries of a dead field or without
  `field_id` in one shared group.
- **Both clamps of `prior` and `removed_at` are N3 of the review, beyond the design text**
  (which clamps only `replaced_at`); flagged for the owner and the spec. They are closed
  under merge: every honest pair/marker is at or below the stamp of the copy holding it.
- **Entries under a marker are dropped ON READ** (design states it under "History merge").
  Why: no merge leaves one, and an item holding one is not a fixpoint of a merge with
  itself (the frozen-style `same_record(ours, merged)` test would restamp it).
  **Consequence for the write rules:** the prototype's `remove_history_entry` adds the
  extra field-form marker but leaves an entry already recorded under that id in place
  until the next merge; here such an entry disappears at the next read. So every mutator
  at 5 must end in `lineage::normalize`, or memory and file disagree. If a law of package 2
  breaks on this, the drop is one line in `normalize_history`.
- Entries with `rev: None` are never deduped, never dropped by a marker and (since slice
  4) never CLAMPED, so an id given later still comes from the stored stamp. They ARE
  counted in the per-group limit of ten and can be cut by it like any entry.
- Tests are in-crate (`lineage::tests`; `Rev::as_bytes` is needed to compare): two plain
  tests + one proptest (idempotence; decoder = normal form; write/read fixpoint; a payload
  with its three lists rotated and reversed reads to the same bytes). Eleven source
  mutants each fail a test. A proptest that fails under a mutant writes
  `crates/vault-core/proptest-regressions/`: delete it after mutation runs.

## Slice 4 as built (2026-12-15): derivation, conversion, legacy stamps, encoder backstop

- `Rev::for_value(field_id, value)` (field form), `Rev::for_entry(namespace, replaced_at,
  value)` (history form), `Rev::is_derived()`, all pub(crate) in `item.rs`. "Derived" is
  ONLY the UUID version nibble 5 (`bytes[6] >> 4`); no flag is stored anywhere. Which of
  the two forms an id is can only be told by deriving again and comparing. A key holder can
  set any bits; an id that merely looks derived gets the conservative rules, harmless.
- N2: the name is built in a `Zeroizing<Vec<u8>>` sized up front; `Uuid::new_v5` cannot be
  avoided without a SHA-1 dependency (sha1_smol is only transitive; RustCrypto list has no
  SHA-1), so its internal hash state and its `Uuid` return value are an unwiped temporary:
  stated in the doc comment of `Rev::derived`. The local byte copy is wiped.
- Vectors pinned in `item::tests::derived_ids_match_the_pinned_vectors`, computed twice
  outside the crate (Python `hashlib`, OpenSSL `sha1`); the test uses `assert!` with the
  vector index, never `assert_eq!`.
- **Conversion `lineage::enter_format_5(item)`**: (1) drop extras named `rev` / `prior` on
  fields and `removed_history_ids` on the item; (2) a field WITHOUT an id gets the field
  form and an empty `prior`, an entry without one the history form of its STORED stamp;
  (3) `normalize`. A field or entry that already has an id keeps it: that is what makes
  the conversion idempotent (re-deriving a history id after the clamp would change it).
  Restamps nothing. No caller yet: `#[cfg_attr(not(test), expect(dead_code, ..))]`, which
  starts warning the moment slice 5 calls it, so it cannot be forgotten.
- **Legacy `removed_history` at 5:** kept, in format 4's own normal form (newest first,
  one each, at most `HISTORY_CAP`; `merge::normalize_removed_history`, now part of
  `normalize`), written back at 5 newest first, never added to, never clamped (matched by
  value). `legacy_removes`: entry rev == history form of (entry namespace, stamp, entry
  value), for derived revs only (the `is_derived` guard is cost only: removing it changes
  nothing, a v4 id never equals a v5 one). Applied in step 1 of `normalize_history`, so
  also on every version 5 read. Bound: <= 10 SHA-1 per derived entry.
- **Encoder backstop:** at 5 a `None` rev is written as the derived id (field form;
  history form from the stamp as held, namespace `field_id` or the item id, so
  `history_to_value` takes the item id). `rev` is therefore ALWAYS written at 5 and only
  `prior` is in the field's reserved list. The `debug_assert` is in `serialize`
  (`lineage::has_ids`), not in the public encoder, which tools, fuzz and the backstop's own
  test call (same reasoning as the manifest-order assert there). Law pinned by proptest:
  `decode5(encode5(pre-5 item)) == enter_format_5(item)`.
  Known cosmetic: a payload written through the backstop is ordered by the `None` it
  holds, not by the derived id; the next read re-orders it.
- The "walk every mutator at 5, assert `has_ids`" test belongs to the write-rule slices.
- Process: when a mutation script reports "passed", check that the mutation APPLIED
  (rustfmt may have re-wrapped the line; my script's assertion error scrolls by). A cargo
  run that seems to hang may be waiting on the build-directory lock of another agent.

## Slice 5 as built (2026-12-15): upgrade behind an explicit version, interim guard

- `upgrade_format(pw, now)` = `upgrade_format_to(FORMAT_VERSION, pw, now)` (private; slots
  wrapped under the AAD of `target`); `enter_version` converts every item with
  `lineage::enter_format_5` when it crosses `VALUE_ID_VERSION` (so a below-4 rotation,
  which also ends in `enter_version(FORMAT_VERSION)`, converts too once the bump lands).
- `VaultFile::parse(bytes)` = `parse_up_to(bytes, FORMAT_VERSION)`; `parse_up_to` is
  pub(crate) and only in-crate tests pass 5 (they build `LockedVault { file }` by hand).
- **Interim guard `UnlockedVault::format_4_rules_only()`** (pub(crate)): `Err(
  UnsupportedVersion(v))` for a vault at >= 5. First statement of EVERY fallible `&mut self`
  method (19: try_insert, update, set_field, set_field_named, remove_field,
  remove_history_entry, clear_history, delete, recover, delete_permanently,
  add_attachment_ref, remove_attachment_ref, replace_attachment_refs, change_password,
  try_add_enclave_slot_with_created_at, remove_slot, rotate_vault_key,
  change_password_and_rotate, replace_attachment_refs_and_rotate), of `merge_from` and
  `restore_content_from` for BOTH sides. Infallible ones: `expire_deleted` and
  `purge_tombstones_older_than` do nothing and return 0; `insert` and `add_enclave_slot[_
  with_created_at]` panic through their `try_` twin; `set_device_id` and
  `header_extras_mut` are not guarded (no rule output). Header-only mutators are guarded
  too, on purpose: nothing has run them at 5.
- **How to lift it (write-rule slices):** one function at a time, replacing the guard by
  the format 5 rule + its test; `tests in src/vault/format5_tests.rs` has a table that
  names every guarded call (a missing guard fails on the error kind, each was checked by
  removing it). Add new `&mut self` methods to that table.
- AAD audit: every `slot_aad` / `item_aad` / `manifest_aad` call takes the header's or the
  file's version; the three places that name a constant are `create` (FORMAT_VERSION by
  definition), `upgrade_format_to` (its target) and `stage_rotation` (FORMAT_VERSION only
  for a vault below 4). HKDF labels and the attachment AAD carry no file version. Pinned:
  a file upgraded to 5 and relabelled 4 is `WrongPassword`.
- Tests are in-crate (`vault::format5_tests`): 9 fixtures of versions 1 to 4 plus a built
  "rich" vault (password set 4 times, one legacy deletion, a trashed item, a stripped
  shell) upgrade, save, are refused by the public parser, read back equal; two upgrades
  agree; the guard table; a file at 5 with `u64::MAX` stamps is repaired on read.

## STATE OF THE TREE AT THE END OF PACKAGE 1 (start here for the write-rule slices)

`FORMAT_VERSION` is 4. Nothing in production creates, parses, upgrades to or merges a
version 5 file; `format::VALUE_ID_VERSION = 5` is the gate everything new is written
against. What exists for 5: the types (`Rev`, `Field.rev/prior`, `HistoryEntry.rev`,
`Item.removed_history_ids`, `HistoryTombstone`), the payload codec
(`encode_item_plain_for`, `decode_item_plain` at 5), the normal form
(`vault/lineage.rs::normalize`, applied by the decoder), the derivation and conversion
(`Rev::for_value/for_entry`, `lineage::enter_format_5`), the upgrade
(`upgrade_format_to(5, ..)`, in-crate tests only) and a read-only vault at 5 (the guard
above). What does NOT exist: any write rule, merge or restore for 5, a fixture at 5.
To build next, in this order: (1) write rules in `vault.rs`, lifting the guard per
function: `prepare_insert` / `try_insert` (fresh ids for whatever the caller carries in,
never trusted), `update` (rev and prior from the item as it was; a value change mints a
rev, pushes prior and, for password/PIN, a history entry), `set_field`, `remove_field`,
then `remove_history_entry` (decide the stamp-keyed API at 5; refusal for a current
value; the extra field-form marker) / `clear_history` / `delete_permanently` +
`expire_deleted` (`strip_tombstone` and `Item::has_content` learn `removed_history_ids`
TOGETHER) / `purge_tombstones_older_than` (id markers by `removed_at`); every mutator ends
in `lineage::normalize` and a test walks them all asserting `lineage::has_ids`; (2) the
format 5 merge and restore beside the frozen ones (dispatch where the guard is now; its
own `item_eq` and canonical field bytes that see `rev`); (3) "A": `v4-empty.vault` fixture
+ `common::v4_vault()` and the format 4 suites retargeted BEFORE the bump; (4) "B": the
bump with `v5-basic` / `v5-history` / `v5-meta`, `tests/common` and the fuzz crate sealing
with the file's version. Do not grow `Item`, `Field` or `HistoryEntry` without telling the
orchestrator (import budget).

## Process lessons from package 1

- Mutation drivers: copy the files to scratch FIRST and restore from disk; a background
  job that hits its time limit is killed without running `finally` and leaves the
  mutation in the source (it left `recover` without its guard once; found by counting).
  Use `cargo test -p vault-core --lib <filter>` for in-crate tests: nextest rebuilds all
  47 integration test binaries per mutant.
- Mutation runs bloat `target/debug` (349k files, 32 GiB after this package): the
  watcher tests of vault-app then stall in `fseventsd` RPCs (0 % CPU, threads in
  `FsEventWatcher::stop`). Remedy from CLAUDE.md: `cargo clean --profile dev` (keeps
  `target/dist`, `target/package`), about 4 minutes to rebuild. Never clean while another
  cargo command of mine is still running.
- `vault-app` `ui::suggest_tests::suggested_passphrases_always_clear_the_master_minimum`
  failed once in a full run and passed 6 reruns plus a second full run: a random draw
  below the app's own minimum, unrelated to format 5. Reported, not fixed.

## Last fix batch of package 1 (2026-12-15, second review: ship with warnings)

- **Carried ids are not state below 5 (W2).** `lineage::forget_ids(item)` clears `rev`,
  `prior`, entry revs and `removed_history_ids`; `enter_version` calls it on every item
  BEFORE `enter_format_5` when a vault crosses into 5, so a session and its own saved
  file upgrade to the same bytes. `enter_format_5` itself still keeps ids it finds (that
  is its idempotence). Whoever converts an item of a pre-5 VAULT (the format 5 merge or
  restore taking a v4 side, package 2) must call `forget_ids` first too. `prepare_insert`
  and `update` do NOT strip ids below 5 yet (write-rule work).
- **"No ids below 5" debug assertion in `serialize`: tried, NOT added.** Whole vault-core
  suite with it: 792 pass, 1 fails, and the one is the carried-ids test itself, i.e. the
  state `insert` still accepts below 5. It fits only after `prepare_insert` / `update`
  strip carried ids below 5; add it then.
- `upgrade_format` on a vault at 5 is `Ok` and a no-op with any password; pinned (the
  `>=` in `upgrade_format_to` was otherwise unpinned: with `==` a release build would
  have re-wrapped a version 5 vault as 4).
- Encoder backstop (N1): `prior` is written only for a field that HAS a `rev`; under a
  derived backstop id the lineage starts empty, as in the conversion.
- Pinned in `vault::format5_tests`: a v4 file relabelled 5 and a v5 file relabelled 4
  are `WrongPassword` by password AND by key (`unlock_with_key`, `sync` feature); a real
  enclave slot (`add_enclave_slot`, no vault-macos needed) is dropped by the upgrade;
  `serialized_len_with` is exact at 5 (compared with an in-crate insert that bypasses
  the guard through `prepare_insert`).
- `legacy_removes` cost (N2, accepted): one SHA-1 per legacy stamp per DERIVED entry on
  every version 5 read; at most ten per entry.

## PRECONDITIONS OF THE BUMP (recorded for the bump slice; nothing built)

1. `merge_from` adopts a peer header by assigning `self.header.format_version` directly
   (`vault/merge.rs`, the `theirs_newer` branch), bypassing `enter_version`: a v4 vault
   adopting a v5 header must convert its own items (`forget_ids` + `enter_format_5`), and
   "adoption by merge equals `upgrade_format`" is a design law.
2. Public `merge::merge_items` and `merge::item_eq` take no version and are called from
   vault-sync (`crates/vault-sync/src/synced/attachments.rs`, `synced.rs`): they are the
   format 4 rules and would be applied to format 5 items unless given a version or a
   format 5 twin.
3. A fixture-level derivation vector: a v4 fixture upgraded to 5, its payload bytes
   computed OUTSIDE the crate (today only the six id vectors and the 690-byte sample are
   independent).
4. N5, for the owner: a v4 entry with a `field_id` and its id-less twin (same value and
   stamp) derive two different revs (namespaces: field id vs item id) and both stay
   after conversion, where the format 4 union collapsed them. Follows from §6.
5. The W5 list above (strip/has_content, format 5 `item_eq`, canonical bytes with `rev`,
   `tests/common` and fuzz sealing with the file's version) and the v4-empty fixture
   before the bump.
