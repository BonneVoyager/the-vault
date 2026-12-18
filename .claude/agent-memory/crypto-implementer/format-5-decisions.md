---
name: format-5-decisions
description: Format 5 build (owner go 2026-12-15) — FORMAT_VERSION stays 4 until the format 5 merge and write rules exist, gate constant VALUE_ID_VERSION = 5, slice plan and order, opaque Rev newtype, the readings accepted for codec / derivation / clamp / legacy markers, independent UUIDv5 vectors, slices 1 (types), 2 (payload codec: encode_item_plain_for, total write order, reserved names) 3 (lineage::normalize on read: clamps, one per rev, ten per field, entries under a marker dropped) 4 (Rev::for_value / for_entry, enter_format_5, legacy stamp match, encoder backstop) and 5 (upgrade_format_to, parse_up_to, the interim guard format_4_rules_only) as built, a STATE OF THE TREE paragraph for whoever starts the write-rule slices, the settled None-rev rule, the W5 must-do list before any file exists at 5, the size_of-based import budget that the new members moved; write-rule slice W1 (2026-12-18: lineage::settle_write behind insert / update / set_field / set_field_named, ids stripped below 5, the no-ids assertion in serialize) with what slice W2 must know; the review fix batch (insert over a held id refused at 5, taken-rev rule, field form for entries without field_id, indexed settle_write) and a STATE OF THE TREE AT THE END OF THE WRITE RULES paragraph for the merge; write-rule slice W2 (2026-12-18: history deletion by id markers, remove_history_entry_by_rev, no local marker cap, strip/has_content/purge learn removed_history_ids) and what package 2 must know; package 3 (merge and restore, 2026-12-18): the accepted 11-slice plan, the 16 accepted readings with the six that are stated limits, slices 1 to 3 as built (item_eq clause, field_tie_bytes, merge/five.rs: winners by bytes, field rule and lineage union, ancestor or loser, marker cap), the accepted restamp rule slice 4 implements, the over-cap self-merge finding (reading 16), the two extra replay exemptions, the derived-id lesson for ancestor tests; the review fix batch (attachments follow the item winner, attribute stamps pinned by `five::raise`, ids assigned in release, six rules pinned) with the limits recorded for §8; slice 4 as built (`merge_from` dispatch and `merge_from_5`, adoption through `enter_version`, public `merged_item`); slice 5 as built (fleet generator `vault/fleet5.rs`, laws 1-5, 8, 12 in `vault/laws5_tests.rs` with their §8 exemptions and two that §8 does not state, the marker-cap measurements, nine mutants), over the limit with a 5a/5b cut proposed; what slice 6 needs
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

(Since 2026-12-18 the write rules are built and reviewed on top of this. Whoever builds
the merge starts at "STATE OF THE TREE AT THE END OF THE WRITE RULES", the last section
of this file; item (1) of the list below is DONE, the next work is item (2).)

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

## WRITE-RULE SLICE W1 AS BUILT (2026-12-18, on 22568e2, uncommitted at the time of writing)

Opened at 5: `try_insert` / `insert`, `update`, `set_field`, `set_field_named` (W2 opened
more, see its section). `FORMAT_VERSION` still 4. Accepted by the orchestrator as one
slice; decisions 2-8 below accepted; the insert-over-an-existing-id question goes to the
security reviewer after W2 (do not change it meanwhile).

**One rule function: `lineage::settle_write(version, item, before: Option<&Item>)`**, the
last statement of `prepare_insert` (`before = None`; it gained a `version: u16` parameter)
and of `update` / `set_field` (`before` = the item cloned when the call began). Below 5 it
is `forget_ids` and nothing else. At 5, in this order:
1. reserved extras dropped (`drop_reserved_names`, shared with `enter_format_5`);
2. `removed_history_ids` AND legacy `removed_history` are replaced by the ones held before
   (empty for an insert): a closure or a carried item cannot write a marker, and nothing
   is ever added to the legacy list;
3. a history entry keeps its id only if `before` holds one equal in all four members
   (`history_order_key`); any other gets `rev = None` for now;
4. per field, by id against `before`: not held (or held without a rev) -> fresh random
   rev, empty `prior`; same value -> rev and prior of before; other value -> fresh rev,
   prior = before's + (old rev, OLD stamp), and when `prev.kind` keeps history an entry
   {old rev, or a fresh one when the old rev is under an id marker; old value; field id;
   `replaced_at` = the field's NEW stamp};
5. `normalize`; random ids for the entries left without one; `normalize` again.
**Why two normalisations:** the limit of ten must cut the caller's entries BEFORE they get
random ids, or which entries stay (and so the file length) depends on a random number and
`serialized_len_with` stops being exact (mutant M10 fails only the walk's size check).

**Decisions where the design was silent (reported to the orchestrator; the owner can
overrule):**
- `insert` is a function of the carried item alone: it never reads the stored item (keeps
  `serialized_len_with` copy-free and exact). SUPERSEDED IN PART 2026-12-18 (security
  review, option b): **at 5 an insert over an id the vault holds, live or tombstone, is
  REFUSED** (`prepare_insert`, first statement: `Malformed("item .. is already in the
  vault; change it through update")`, nothing changed; `serialized_len_with` returns the
  same error, also for an id twice in one `extra`). Reason: a replacement started a new
  lineage and dropped the markers, so a clone taken before a deletion brought the deleted
  value back. Below 5 a replacement works as before.
- Carried history on insert: values kept, fresh ids, the ten-per-group limit applied,
  `replaced_at` clamped to the item's stamp (the orchestrator's reading). Carried legacy
  `removed_history` is dropped at 5 too (it could match nothing: only derived ids match).
- `update`: history entries the closure adds or alters keep their value under a fresh id;
  one it removes is gone without a marker (as at 4); markers and legacy stamps cannot be
  changed through the closure at all.
- `update` at 5 RECORDS the old password / PIN when the closure changes the value (design
  "a write"); below 5 it still records nothing (only `set_field` does). An unchanged field
  is not restamped by `update` (its diff rule); "same value restamps" is `set_field`.
- `set_field` at 5 with the value the field already has records NOTHING (at 4 it pushes a
  duplicate entry); no stamp walk, so no "history stamps exhausted" error at 5.
- `set_field` at 5 clones the whole item as `before` (one rule path for the reviewer,
  the cost `update` already pays); the format 4 branch is untouched (`by_stamp`).
- The kind check uses the kind before the write; a value changed back to an old value is
  a new value (fresh rev): revs are never reused by value.

**Assertion added in `serialize`:** below 5 every item passes `lineage::has_no_ids` (no
rev, no `prior`, no id marker). Holds over the whole workspace suite and the ledger; no
downstream crate names `Rev`, `prior` or `removed_history_ids`.

**Tests:** `src/vault/write5_tests.rs` (in-crate). `five()` opens a version 5 file built
once (`BASE`, the `rich()` vault of `format5_tests`, whose helpers are now `pub(super)`);
`settled(v)` = every item a fixpoint of `normalize` (`lineage::tests::same`, now
`pub(crate)`), `has_ids`, `replaced_at <= modified_at`; `check(v)` = settled + the saved
file reads back equal in memory order and payload bytes, twice. Six rule tests and one
proptest walk (`apply`: 0 insert incl. replacement with a size prediction, 1 set_field,
2 set_field_named, 3 update with eight closure behaviours, 4 a marker planted directly
then normalised). Twelve mutants of the rule lines, in a scratch copy: all fail a test.
**For W2:** add each opened call to `apply` and replace op 4 by the real deletion calls;
take its four entries out of the guard table; a new `&mut self` method goes into it.

**What W2 must know:**
- Deletion calls write `removed_history_ids` directly and end in `lineage::normalize`
  (NOT through `settle_write`, which would restore the markers from `before`).
  The app's order `remove_history(..)` then `apply_edit(..)` (vault-app `state/edit.rs`)
  works with that: the later `update` keeps the markers it finds.
- `remove_field` needs no id rule (a removal records no value, design §8), only the guard
  lift and the normal form; through `update` a removed field already works at 5 and its
  entries fall into the shared group.
- The fresh-rev-under-a-marker rule looks only at ID markers of the item. W2's "deleting a
  derived entry also marks the field-form id unless current" is what puts a field's own
  rev under a marker in practice.
- `strip_tombstone` / `Item::has_content` + `removed_history_ids`: unchanged W5 item.
- `update` and `set_field` work on tombstones at 5 as at 4 (the walk includes the trashed
  item and the stripped shell).

**Not yet in the bump list above (add to the bump checkpoint):**
6. Spec text for 02: `update` records a changed password at 5; `set_field` with the same
   value records nothing; insert trusts no id; a replacement through insert (open above).
7. vault-app / vault-cli tests that plant history through an `update` closure or assert a
   planted `replaced_at` ahead of the item stamp will see fresh ids and the clamp at 5;
   the app's edit buffer keys removals by stamp (`removed_history: Vec<Millis>`), which a
   closure can no longer write at 5 (design §7: keyed by rev).
8. vault-app's `apply_edit`: check that a changed password is not recorded twice once
   `update` records at 5 (it is not, if the value goes through `set_field` first and the
   later `update` sees an equal value; verify when the app slice starts).

**Process:** the scratch prototype is GONE (`f5-proto/src` and `tests` are empty
directories since 2026-12-17); the design text is the only reference. Size: W1 came to
+523/-46 against a 350 target (rule code ~115 lines with docs, tests 364): the ten named
rule tests plus a walk cost ~250 + ~110 lines after rustfmt. Plan W2's tests at that rate
and propose the split BEFORE writing, e.g. rules + rule tests, then the walk.

## WRITE-RULE SLICE W2 AS BUILT (2026-12-18, on top of W1, uncommitted at the time of writing)

Opened at 5: `remove_field`, `remove_history_entry`, `clear_history`, `delete`, `recover`,
`delete_permanently`, `expire_deleted`, `purge_tombstones_older_than`; new public
`remove_history_entry_by_rev(id, &Rev, now)`. STILL GUARDED (the table in
`format5_tests.rs`, 12 entries): `add_attachment_ref`, `remove_attachment_ref`,
`replace_attachment_refs`, `change_password`, `try_add_enclave_slot` (+
`_with_created_at`), `remove_slot`, the three rotations, `merge_from`,
`restore_content_from`; `add_enclave_slot` panics through its twin.

**Deletion (design §4 "Deletion", §6), in `lineage.rs`:**
- `is_current(item, entry)`: the entry names a LIVE field whose `rev` AND value equal the
  entry's. Never deleted. An entry that only borrows the rev (other value) is deletable.
- `deletion_marks(item, pick) -> Vec<Rev>`: for every picked entry that is not current,
  its own rev; and, when that rev `is_derived()` AND the entry has a `field_id`, also
  `Rev::for_value(field_id, value)` unless the live field of that id holds that value NOW
  (by value). A dead field has no current value, so the field form is marked. An entry
  WITHOUT `field_id` (W3 of the review, fixed 2026-12-18): the field form is marked under
  EVERY live password or PIN field that does not hold the value now; text fields never.
  Cost accepted: the same value as a stale pre-upgrade device's current value of ANOTHER
  password field of the item is then not recorded when it loses a merge.
- `remove_marked(item, revs)`: markers at `removed_at = item.modified_at` (the caller
  restamps FIRST, else the clamp pulls the marker back), then `normalize`, which is what
  takes the entries out. Consequence, accepted: an entry already stored under the field
  form of that value (a loser a merge recorded) goes with it, same value of the same field.
- `UnlockedVault::delete_history(id, now, pick) -> Result<bool>` (private) is the one path:
  marks, restamps `stamp(now, modified_at)`, `remove_marked`; `Ok(false)` = nothing
  deletable, nothing changed, NO restamp.
- `remove_history_entry` (stamp-keyed, signature unchanged) at 5: every entry at that
  stamp that may be deleted; current ones stay; `Malformed(".. is the current value ..")`
  only when nothing at the stamp was deletable; unknown stamp as before. Stamps are NOT
  unique at 5 (no stamp walk, clamps), so the app needs the rev-keyed call: added.
- `remove_history_entry_by_rev`: below 5 always `Malformed("unknown history entry ..")`
  (no entry has an id); no message ever holds the id.
- `clear_history` at 5: everything but current entries; no-op without restamp when
  nothing is deletable.
- **No marker cap in a write (decision).** The design's cap drops only markers "neither
  side holds as an entry or a current value"; inside one item a marked entry never stays,
  so a local cap would drop exactly the markers a stale peer still needs. Growth is one or
  two markers per user deletion, bounded by the purge and by the merge's cap.
  PACKAGE 2 MUST apply max(64, 10 x (password and PIN fields + 1)) in the merge.

**Other calls:**
- `remove_field` at 5: guard lift + `lineage::normalize` (its entries join the shared
  group of ten, the oldest can leave); `prior` goes with the field; no value recorded, no
  history marker (design §8).
- `delete`, `recover`: guard lift only (they only raise `modified_at`; a raised stamp
  keeps the normal form). Whole-item rules unchanged.
- `strip_tombstone` empties `removed_history_ids` too and `Item::has_content` counts them
  (W5 item DONE): a tombstone holding only markers is in the trash, so a strip reaches it.
  Below 5 the list is always empty, so nothing changes there.
- `expire_deleted`: guard lift. `purge_tombstones_older_than`: also drops id markers with
  `removed_at < cutoff` (one unconditional line), legacy stamps as at 4; no restamp.
- `item_eq` was NOT touched: no write needs it. Still on the bump list for package 2.

**Reading the orchestrator asked a test for:** a deleted value that is SET AGAIN and then
replaced IS recorded again (new use, fresh rev, no marker names it; design: "so the value
just replaced is not swallowed by that marker"); the deleted RECORDS stay deleted. Pinned.

**Could be opened with a guard lift + tests (not opened, by reading only):** the three
attachment-ref calls (they touch attachments and the item stamp only), `change_password`,
`try_add_enclave_slot*`, `remove_slot` (header only, slot AAD from the header's version).
The three rotations keep the version from 4 up (`stage_rotation`), so 5 stays 5, but they
re-seal everything: they want their own tests at 5, not a one-line lift.

**Insert over an existing id: call-site answer (2026-12-18).** No production code does it:
merge and restore write `self.items` directly; importers build `Item::new`; the app
inserts new items (`state/edit.rs`), `as_new_item` and `copy_item` (`state/viewer.rs`: a
whole clone of a backup item under a fresh id, so it carries ids, history and markers in);
the CLI adds and imports. Measured with a probe (scratch copy, `try_insert` panicking on
an existing id, every suite run): TESTS that replace through insert, mostly the idiom
"clone the stored item, change it, insert it back": vault-core `roundtrip`
(insert_stamps_modified_at_and_device_id), `mutation` (try_insert_over_an_existing_id_..),
`serialized_len` (3), `tamper` (guarantee_6_rollback_item_record), `recently_deleted`
(delete_on_stripped_tombstone_..), the two format 5 tests of `write5_tests`; vault-sync
`tests/restore_restamp.rs` (8 tests, helper `rename`); the ledger's
`hunt_core_1207::hc7_09`; vault-app 9 history tests (helpers like `set_history` in
`screens/item_window.rs`, detail history tests, one in `state_tests.rs`); vault-cli none.
At the bump those helpers lose lineage and markers at 5 unless the rule changes or they
move to `update`. Probe lesson: grep the failure text, not only FAIL lines (the ledger's
other failures in a scratch copy are its CLI binary path, not the probe).

**Tests (`write5_tests.rs`):** five rule tests for W2 (`marked()`, `is_current_value()`
helpers) and the walk extended to 13 ops (4 = a marker planted on a value in use, which no
call makes and only a merge can; 5-12 the opened calls; the vault may be emptied by the
purge). Twelve mutants in a scratch copy, all killed; note the walk alone does NOT catch
"strip keeps markers", "markers are not content" or "remove_field without normalize": the
rule tests do.
**Size:** W2 +341/-39 (rules ~160 with docs, tests ~180), measured after the rule tests.

**Added to the bump list (beyond W1's 6-8):**
9. The merge must apply the marker cap (above); no write does. A marker on a value in
   use is a legal state after a merge (the walk's op 4 plants it); W1's fresh-rev rule is
   what handles the next write.
10. vault-app: history rows keyed by `rev` and deleted through
    `remove_history_entry_by_rev`; an entry that `is_current` is not listed (design §9.2;
    `lineage::is_current` is pub(crate): the app needs a public way to ask, e.g. a method
    on `Item`). Spec 02 text for the new call and for the stamp-keyed call at 5.
11. 02 / 03 text: `has_content` and the strip count eight lists; the purge drops id
    markers by `removed_at`; no field-form marker for an entry without `field_id`.

## REVIEW FIX BATCH OF THE WRITE RULES (2026-12-18; review: ship with warnings, no critical)

- **W1 insert over a held id refused at 5** (see the corrected W1 decision above).
  `copy_item` in the app (a whole clone under a NEW id: values under fresh ids, markers
  dropped) is confirmed right and unchanged.
- **N1 taken rev:** `settle_write` records the replaced value under a FRESH rev not only
  when the old rev is under a marker but also when `before` holds an entry with that rev
  and ANOTHER value (a damaged or planted entry; it would win "one entry per rev" at a
  later stamp and swallow the value). Same-rev same-value (the rename-wins twin) still
  shares the rev and dedupes.
- **N3 index:** `settle_write` looks `before` up through a `BTreeSet` of
  `history_order_key`, a `BTreeMap` rev -> value (valid because `before` is in the normal
  form, one entry per rev) and a `BTreeSet` of marked revs. Measured on 4,000 password
  fields / 40,000 entries: ~35 ms per write release, ~0.28 s debug, the same for one or
  all fields changed (the reviewer's scan figure: 0.6 s). No timing test.
- **W3** above; **N2** doc of `remove_history_entry_by_rev` (two entries can leave);
  **N4** doc of `not_deleted` back on it.
- **Tests now pin the rules:** the reviewer's seven surviving mutants (reconstructed from
  the descriptions) and five for the new rules all fail a test. Lesson: a rule test must
  use a state where the wrong rule gives another result: a field WITH a lineage, a clock
  BEHIND the item (field stamp != item stamp, `stamp(now, ..)` != `now`), two entries at
  one stamp, a field that is GONE, a closure that alters a value under a kept id.

**For the owner and the bump list (recorded, NOT built):**
- N5: a marker with a derived id is a UUIDv5 of the deleted value; the field-form one
  holds no stamp, so a deleted PIN is guessable by a key holder until the marker leaves.
  No write caps markers, and `purge_tombstones_older_than` has no production caller
  (`vault-app/src/state.rs:436`).
- N6: delete a derived entry while its value is in use (no field form marked), replace
  the value, delete the new record: no field-form marker exists and a pre-upgrade file
  returns the value. A variant of the §6 transitional limit.
- A stale clone written through `update(|i| *i = older_clone)` brings a deleted value
  back under a fresh id (an entry the closure adds is the caller's new entry by rule): a
  stated limit of the API unless the owner wants otherwise.
- App before the bump: `remove_history(..)?` aborts the whole Save on the current-value
  refusal (`state/edit.rs:723`, `:1251`); two passwords changed in one Save share
  `replaced_at`, so the stamp-keyed delete removes both: the app must use
  `remove_history_entry_by_rev`.
- Test helpers that replace by insert run at 4 today and must "move to `update` or a
  version 4 vault" at the bump: vault-core `roundtrip`, `mutation`, `serialized_len` (3),
  `tamper`, `recently_deleted`; vault-sync `tests/restore_restamp.rs` (`rename`, 8
  tests); ledger `hunt_core_1207::hc7_09`; vault-app 9 history tests (`set_history` in
  `screens/item_window.rs` and the detail / state history tests).

## STATE OF THE TREE AT THE END OF THE WRITE RULES (2026-12-18; start here for the merge)

`FORMAT_VERSION` is still 4; a version 5 vault exists only in in-crate tests
(`upgrade_format_to(5, ..)`, `parse_up_to`). At 5 every item-content mutator has its rule:
`try_insert` / `insert` (new ids only), `update`, `set_field`, `set_field_named`,
`remove_field`, `remove_history_entry`, `remove_history_entry_by_rev`, `clear_history`,
`delete`, `recover`, `delete_permanently`, `expire_deleted`, `purge_tombstones_older_than`.
Still refused at 5 by `format_4_rules_only` (table of 12 in `vault/format5_tests.rs`): the
three attachment-ref calls, `change_password`, the enclave-slot calls, `remove_slot`, the
three rotations, `merge_from`, `restore_content_from`.
**What a state written by these rules looks like (the merge's input):**
- every item is a fixpoint of `lineage::normalize`, `has_ids`, `replaced_at <=
  item.modified_at`; every `prior` pair and marker is at or below the stamp of what holds
  it; below 5 no item carries an id (`has_no_ids`, asserted in `serialize`);
- a field's `rev` changes exactly when its value changes; `prior` gains (old rev, OLD
  stamp); the recorded entry is {old rev | fresh rev if marked or taken, old value,
  field id, `replaced_at` = the field's NEW stamp}, only when the kind BEFORE kept history;
- an entry may carry the rev AND value of its live field only after a merge (no write
  makes one; `is_current` protects it); a marker on a rev in use is likewise only a
  merge's doing; a write never caps markers and never adds to legacy `removed_history`;
- a deletion writes the entry's own marker, plus the field form(s) for derived entries,
  all at the item's new stamp, and the entries are gone in the same call;
- a stripped shell holds no marker; `has_content` counts markers.
**The merge must supply:** its own `item_eq` / `same_record` over `rev`, `prior`, markers;
canonical field bytes that see `rev` but not `prior`; the marker cap; conversion of a
pre-5 side (`forget_ids` then `enter_format_5`); a result that is again a fixpoint of
`normalize` with the invariant (the walk in `write5_tests.rs` and its `settled` / `check`
helpers are the pattern for the merge's property tests; real version 5 states come from
`five()` and the walk's `apply`). The laws are in `docs/format-5-design.md` §5 and
`PROGRESS.md`; the prototype is gone. Bump list: sections "PRECONDITIONS OF THE BUMP",
W1 6-8, W2 9-11 and the fix batch list above.

## PACKAGE 3 (MERGE AND RESTORE AT 5): PLAN AND READINGS ACCEPTED 2026-12-18

Orchestrator's naming: package 3 = the format 5 merge and restore (the write rules were
"package 2"). Plan accepted as outlined: 1 comparison + tie bytes; 2 item merge part 1;
3 item merge part 2 (ancestor or loser, marker cap); 4 `merge_from` dispatch, adoption
through `enter_version`, derive on merge, restamp, public `UnlockedVault::merged_item`;
5 fleet generator + algebraic laws; 6 comparison with the reference model + linear work;
7 history laws; 8 restore at 5; 9 upgrade / mixed-fleet / restore laws; 10, 11 probes.
No guarded mutator is opened in this package (attachment refs first thing in the next).
**Reference model:** `src/vault/merge/model5.rs`, written by ANOTHER agent from the design
text alone (`merge_items(ours, theirs) -> Item` unstamped, `merge_record(ours, theirs) ->
Item` with the final stamp; may use the crate's types, `Rev` and the codec, nothing of
`lineage.rs`, `merge.rs`, `five.rs`, no shared constant). **Do not read, open or edit it
before slice 6**; slice 6 adds `#[cfg(test)] mod model5;` under `mod oracle;` in `merge.rs`.
Exclude it from numstat and from scratch copies (`rsync --exclude model5.rs`).
**Process rules of this package:** the index holds the owner's staged work, so never
add/commit/stash/restore/reset/checkout; measure each slice against a copy of
`crates/vault-core/src` taken outside the repository (`/private/tmp/f5-pkg3-snap/sN`,
`git diff --no-index --numstat`); a slice past ~400 lines: STOP and report the cut.

**The 16 readings, all accepted (the owner can overrule). Stated LIMITS, to reach the spec
text: 5, 6, 11, 12, 14, 15.**
1. "In the kept copy's `prior`" = the kept copy's INPUT list, before the union.
2. "Full `prior`" = that input list at `LINEAGE_CAP`; "older" = strictly below its least stamp.
3. A derived dropped copy is recorded at its own FIELD stamp; derived = `is_derived()` of
   the dropped field's rev.
4. The marker check reads the merged union before the cap; legacy stamps are never
   consulted for a field's current value.
5. LIMIT: same rev with different values (hand-made file) is the same value: no loser.
6. LIMIT: a loser whose rev already names an entry with another value: one entry per rev
   by the write order, the value can be swallowed (a merge cannot mint a random rev).
7. Item winner and two tombstones: whole payload at 5, `prior` included; only the field
   tie leaves `prior` out.
8. The marker cap counts password and PIN fields of the MERGED item; "neither side" = the
   two inputs.
9. Legacy `removed_history`: union, cut to ten, as at 4.
10. "Two different records" = `same_record` after conversion, `created_at` and bound
    record keys included.
11. LIMIT: ours below 5, peer at 5 with an unstamped header (no writer makes one): refuse,
    nothing changed (our slots cannot be re-wrapped).
12. LIMIT: restore with ours below 5 and a backup at 5: `UnsupportedVersion` (restore
    never moves the header).
13. Restore: every new entry at `t` (no stamp walk); markers keep `removed_at`; a field
    ours does not hold gets a fresh rev even if the backup had one.
14. LIMIT: a loser of a field the merge removes is not recorded (03 §5, as today).
15. LIMIT: the whole-item rule drops the losing side's markers, as the design says.
16. Convergence when the marker cap fires is not in §8: MEASURE in slice 5 and report; do
    not design around it.
Also decided: public `merge::merge_items` stays the format 4 rules (documented as such in
slice 4); vault-sync `synced/attachments.rs:624` must call `ours.merged_item(theirs, id)`
before the bump (bump list; one line, the vault-sync implementer).

## SLICE 1 AS BUILT (2026-12-18): +94/-2

- `merge::item_eq` has one more clause, private `merge::ids_eq`: every field's `rev` and
  `prior`, every entry's `rev`, `removed_history_ids`, each in the order held. `field_eq`
  and `history_entry_eq` (called by the frozen merge's shortcuts) are NOT touched. Below 5
  the clause is always true (`has_no_ids`). No signature change: vault-sync's `holds_items`
  needs no edit.
- `format::field_tie_bytes(f)` (pub(crate)): `field_to_value(f, 5)` with the `prior` entry
  taken out, canonical bytes. NOT the same as the frozen `field_canonical_bytes` (pre-5
  shape, no `rev`).
- `vault/merge5_tests.rs` (in-crate, `#[cfg(test)] mod merge5_tests;` in `vault.rs`);
  `write5_tests::{five, forged, apply, Op}` are `pub(super)` now.

## SLICE 2 AS BUILT (2026-12-18): +552/-5, over the limit; accepted as 2a / 2b (review boundary)

`src/vault/merge/five.rs` (285 lines, 66 of them docs and comments), `pub(crate) mod five;`
in `merge.rs` under `expect(dead_code)` outside tests (as `field_tie_bytes`): both
expectations turn into "unfulfilled" warnings the moment slice 4 calls the module, so they
cannot be forgotten. A CHILD of the frozen module on purpose: it imports the parent's
private `FieldIndex`, `cap_field_tombstones`, `cap_attachment_tombstones`,
`normalize_field_tombstones`, `normalize_attachment_tombstones`, `normalize_attachments`,
`merge_created_at`, `field_content_eq`, `item_eq` by name, no glob; `merge.rs` itself gained
only the `mod` line.
- `five::merge_items(ours, theirs) -> Item` (pub(crate)): tombstone rows through
  `five::item_winner` (pub(crate), slice 4 needs it for the record keys), else `merge_live`;
  `modified_at = max`, `created_at` minimum; `debug_assert!(has_ids)` on both inputs.
- `item_order`: stamp, then `encode_item_plain_for(5, ..)` bytes; `item_eq + created_at`
  shortcut first. `field_order`: stamp, `rev`, then `field_tie_bytes`
  (`field_content_eq` shortcut). `joined(kept, dropped)`: kept + dropped `prior` + the
  dropped `(rev, stamp)` when the rev differs; the normal form does the rest.
- `pick` for the four attributes: effective stamp, then value bytes; the recorded stamp is
  the 03 §5 rule unchanged.
- Field markers and attachments: the 03 §5 logic written again with the parent's
  helpers (about 30 lines; the frozen `merge_live` is not refactored). **An attachment id
  both sides hold still resolves to OURS' copy** (03 §5; the design does not list it among
  the ties): byte commutativity therefore needs the two copies to be equal, which a
  reference is by immutability.
- History, id markers, legacy stamps: both lists joined, then ONE `lineage::normalize`
  with the final `modified_at`. No loser is recorded and no marker cap exists yet.

**Found while writing the tests (keep):** the item merge alone is NOT idempotent at equal
item stamps (`merge(m, x)` can name `x` the item winner by bytes and take its `device_id`,
unknown keys and field order); it is under the restamp. So slice 4 must implement exactly
the rule the tests already write out (`merge5_tests::folded`): with `record(a, b) =
item_eq && created_at ==`, `tie = ours.modified_at == theirs.modified_at &&
!record(ours, theirs)`, `verbatim = record(theirs, m) && theirs.modified_at >
ours.modified_at`: stamp `max + 1` iff `tie || !(record(ours, m) || verbatim)`. Then both
directions are byte-equal and a second fold of either input is a no-op (walk, 3,000 cases).

**Tests (`merge5_tests.rs`, 7 so far):** helpers `two()` (devices 0xA / 0xB on
`write5_tests::BASE`), `identical` (item_eq + created_at + payload bytes at 5), `merged`
(asserts both directions equal), `settled` (one item), `folded`, `meet`, `cases(default)`
(`VAULT_PROPTEST_CASES`). Rule tests use states where the wrong rule gives another result:
the LESSER device id holds the greater bytes; the copy that must lose a same-rev tie holds
the lineage; planted revs `[0xF0; 16]` / `[0x0F; 16]` so the rev and the bytes disagree
(an icon makes the map one entry longer, which decides the bytes before the rev does);
a marker AT the field's stamp; an attribute stamp of `None`. The comparison with the
frozen merge builds its two devices at format 4 (the attachment calls are guarded at 5),
takes `merge::merge_items` there, upgrades both and compares the members format 5 leaves
alone. The walk excludes the insert (0) and the purge (12) so the three shared items stay.
Twelve mutants in a scratch copy (`/private/tmp/f5-pkg3-scratch`, own target dir, driver
`tools/mutate.py`, specs `tools/s2.py`): all killed.
**Proposed cut reported to the orchestrator:** 2a = rules + the three rule tests and
helpers (about 420); 2b = comparison with the frozen rules + the walk (about 130).
Clippy: a tuple of two unit calls as a statement is `unnecessary_operation`.

## SLICE 3 AS BUILT (2026-12-18): 3a +329/-11 (rules + one test per clause), 3b +83 (replay law)

Slice 2 was accepted as 2a/2b (a review boundary only). The restamp rule of `folded` is
ACCEPTED as what slice 4 implements; the model's author reads it the same way, with two
consequences to watch in slice 6: a live item that wins whole over a tombstone with a
higher stamp is restamped; identical inputs whose merge changes them are restamped.
"Ours' copy" of an attachment id both sides hold: kept, a LIMIT for the spec, the security
reviewer is asked about it.

**Rules (`merge/five.rs`, now 402 lines):**
- `merge_live` collects `(kept, dropped)` INPUT copies of every field both sides hold,
  normalizes the joined item, asks `losers(&item, &conflicts)`, pushes what it returns,
  normalizes again, then `cap_markers(&mut item, ours, theirs)`.
- `losers`: a dropped copy is recorded as `{its rev, its value, field id}` when its kind
  keeps history, its rev AND its text differ from the kept copy's, its rev is not in the
  kept INPUT `prior`, and the field is in the merged item. `replaced_at` = kept field stamp;
  the dropped field stamp when the kept input `prior` has `LINEAGE_CAP` pairs and the
  dropped stamp is strictly below every one of them, or when the dropped rev
  `is_derived()`; a derived copy is not recorded when the normalised history holds its
  value in an entry of that field or one without `field_id` (index `HashSet<(Option<Uuid>,
  &str)>` built once, only when a field lost).
- **No explicit "rev under a marker" test:** the pushed entry is dropped by the second
  `normalize` (an entry under a marker never stays), which is §4's "unless that rev is in
  `removed_history_ids`"; an explicit check would be an unkillable mutant.
- `cap_markers`: private `MARKER_CAP = 64`; cap = max(64, `HISTORY_CAP` x (password and PIN
  fields of the MERGED item + 1)); drops oldest first (the end of the newest-first list)
  only markers whose rev neither INPUT holds as an entry's or a field's rev; one linear
  pass with a keep mask, not the parent's `cap_tombstones` (its `Vec::remove` is quadratic
  when a held tail is long).

**Findings to carry (reported to the orchestrator 2026-12-18):**
- **Over the cap, `merge(a, a)` changes `a`, on states the REAL write rules produce** (70
  values set and each record deleted = 70 markers; no read or write caps). The merge takes
  the six oldest; `folded(a, a)` is restamped (+1); the same copy folded again is quiet.
  Pinned: `an_item_the_write_rules_left_over_the_marker_cap_changes_when_merged_with_itself`.
  The second shape (marker kept on the first merge because one side held the entry,
  dropped on the next when neither does) is the same two-step as format 4's field-marker
  cap. This is reading 16: for the owner; the rule was NOT changed.
- **One rev under two field ids cannot come from a write or a merge** (a value's id is
  random or derived under its field's id; an entry takes its field's id; `update` gives a
  re-homed entry a fresh id; a field whose id changes is a new field). Hand-made only:
  comment in the module docs, no code.
- **Replay law (law 5) needs two more exemptions than the outline listed:** an item that
  has been a tombstone on some device (a live copy that wins whole drops the deleter's
  lineage, markers and unsynced values, so the deleter's earlier live file is then a
  concurrent copy; §8 "edit after a delete"), and entries or fields an `update` closure
  removed (no marker, by the write rules). Slice 5 must carry both.

**Tests added (`merge5_tests.rs`, 15 in all):** 3a: `stamps(item, value)`, `stale(value,
at)` (a device whose password copy is a pre-5 one: derived id, no lineage); ancestor /
concurrent at the KEPT FIELD stamp; equal values and a copy under a field-form marker;
derived at its own stamp / not when held (same field, id-less entry; another field's entry
is no record); the window with 32 pairs, the boundary stamp and 31 pairs; the dropped
copy's kind and a planted field marker; the cap at 64 and 90 with a held marker; the
over-cap self merge by real writes. 3b: `Past` (states per device until they meet, shared
afterwards; exempt ids) and the proptest
`a_replay_of_any_state_an_item_descends_from_changes_nothing` (op 5 mapped to 1, bits 5-7
of op 3 masked; pairs at one stamp skipped because op 4 plants a marker without a stamp;
about 20 % of pairs judged, two of the three base items are tombstones). Both walks pass
at 3,000 cases.
**Mutants (scratch copy):** twelve for 3a, eleven killed at once and ONE SURVIVED: "no
ancestor test". **Lesson:** every value of `write5_tests::BASE` carries a DERIVED id, and
for a derived dropped copy the "already holds its value" rule gives the same answer as the
ancestor test. An ancestor test must use a value written AT format 5 (random id), two
values back, so that a wrongly recorded copy would move the existing entry's stamp. Test
rewritten, mutant killed; the replay law kills it too (and "own pair not added").

## REVIEW OF SLICES 1-3 (2026-12-18: ship with warnings) AND THE FIX BATCH: +192/-46

Reviewer: every rule matches §4/§6 and the 16 readings; 720,000 differential pairs
against the reference model commutative by bytes; no ping-pong in ~29,000 three-device
walks under the `folded` restamp rule. Fixed in `merge/five.rs`:
- **W1 an attachment id both sides hold resolves to the ITEM WINNER's copy** (not ours').
  `update` at 5 accepts an in-place change of a held reference; with "ours" the two
  directions differed and, under the restamp, two devices stamped past each other for ever.
  A DEPARTURE FROM 03 §5 AT 5 ONLY: for the spec. The frozen format 4 merge loops the same
  way: an INHERITED DEFECT, noted for the owner, not touched; `update` not changed.
- **W3 `five::raise(item, to)`** (pub(crate)): when an item's `modified_at` moves up, each
  attribute stamp it lacks is first pinned at the stamp it had, as every write does
  (`vault.rs` `restamp`, 01 §4). Used where a side taken whole is lifted to the max and by
  the restamp (`max + 1`). An item already at `to` is not touched (it stays the record it
  was). `pick` needed nothing: a kept side without a stamp is never the lesser
  `modified_at` unless the other side stores one, which 03 §5 already materialises (a
  clause I added for it was an equivalent mutant and went out again). NOT in
  `enter_format_5` (it would change upgraded bytes; owner decision if ever wanted).
- **N3 a copy without its ids:** `merge_items` converts both sides (`enter_format_5` on
  clones) when either lacks an id, in release too; no panic path, no debug assertion.
- **N2 attachment lookups by index** (marker map, id sets) and one generic
  `cap_oldest(markers, cap, droppable)` for id markers, field markers and attachment
  markers: the parent's `cap_tombstones` semantics in one pass (`five.rs` no longer imports
  the parent's two cap functions).
- **N1 doc:** the history is `normalize` twice when a loser is recorded; equal to one pass
  unless one rev sits under two field ids (hand-made). Code unchanged (the derived-copy
  rule needs the normal form before it decides).
- **W4 six unpinned rules, each now killed:** a held text does NOT suppress a non-derived
  loser; a marker naming only a field's current value is protected by the cap; theirs'
  legacy stamps are unioned; a whole-item result gets the minimum `created_at`; unknown
  keys follow the item winner; one rev with another text records nothing (reading 5).

**For the spec / §8, recorded on the orchestrator's instruction (owner to see):**
- MARKER CAP (reading 16), stays as built, a stated limit: an over-cap item changes and is
  restamped ONCE when merged with an equal copy; once the cap has fired, a file from
  before the capped deletions can bring a deleted value back; the laws exempt an input or
  result over the cap; vault-sync uses `merge_from(..).changed()` as a containment test
  (`synced.rs:874`, `backup.rs:832`, `synced/reconcile.rs:553`, `:992`), where a copy
  holding an over-cap item never tests as covered (fails closed).
- A password or PIN copy that loses to an equal-valued TEXT copy is recorded in one merge
  order and not in another.
- The field-removal replay limit also fires when the field came back through a third
  device's later edit.
- Attachments at 5: the item winner's copy (above).
**For slice 5's fleet generator (NOT fixed in the item-level walk):** the replay
exemptions there are wider than §8: any item ever a tombstone is exempt for good (and two
of the three base items are tombstones); `history.len() >= 10` counts the item, not the
field group; `meet` installs the result on both devices at once. The generator must
narrow all three.

**Process:** the mutation driver must `os.utime` a file after restoring it: the restored
copy keeps an mtime older than the mutant's build, and cargo then runs the MUTANT binary
as the next run's baseline (seen once: a baseline "failure" that was the last mutant).

## SLICE 4 AS BUILT (2026-12-18): +419/-23 (first clean point 402); `merge_from` at 5

Proposed review boundary if wanted: 4a dispatch, adoption, refusal, restamp (about 330);
4b the divergent-state upgrade laws and `merged_item` (about 110).
- `merge.rs`: the two guard lines became the dispatch (`max(version) >= VALUE_ID_VERSION`
  -> `self.merge_from_5(other)`), the frozen body below it untouched; doc on the public
  `merge_items` (format 4 rules, see `merged_item`); the `expect(dead_code)` on `mod five`
  and on `format::field_tie_bytes` are gone.
- `five.rs`: `UnlockedVault::merge_from_5` (pub(super)); order: vault id; BOTH versions
  read; `peer_header_wins` (the frozen tuple written again); the reading-11 refusal
  (`ours < 5 && !adopt` -> `Malformed`, before anything is touched); on adoption
  `enter_version(peer version)` when ours is below it (converts our items, drops what the
  versions crossed drop), then the peer's epoch, slots, kdf, stamps, extras and keys; every
  peer item through `entering(peer version, item)` (`Cow`: as it is at 5, else a clone,
  `forget_ids`, `enter_format_5`), peer-only items included; record keys by
  `five::item_winner` then `record_keys_bytes`, gate as before; stamp rule = `folded`
  with `raise`. No explicit `record_extras.clear()`: `enter_version` crossing 3 does it.
- New PUBLIC `UnlockedVault::merged_item(&self, other, id) -> Option<Item>`: the merged
  content for the two vaults' versions, `modified_at` = the greater input (the saved record
  may be one past it), the one side's item (converted in a mixed pair) or `None`.
  vault-sync `synced/attachments.rs:624` must call it before the bump (bump list).
- `format5_tests`: `FIXTURES` is `pub(super)`; the guard table lost `merge_from` (11
  entries; `restore_content_from` keeps its guard in both directions).
- Tests `src/vault/merge_from5_tests.rs` (5): every fixture and `rich()` takes its own
  upgrade in as a peer and equals it (`state` whole), and the reverse is `!changed()`;
  `up(S1) + up(S2) == up(S1) + S2 == S1 + up(S2)` on two parted format 4 states (build the
  upgraded peer ONCE: each upgrade wraps the slots with fresh nonces); three stamp cases at
  5 with both directions byte-equal and one direction after the other; the refusal; the
  record key and the attribute pin through `merge_from`; `merged_item` for the four
  version pairs. Note: two devices that each replaced one value at format 4 leave TWO
  entries of it after conversion (the history-form id holds the stamp), as format 4 did.
- Eleven mutants in a scratch copy, all killed.

## SLICE 5 AS BUILT (2026-12-18): +619/-7, OVER the limit; cut proposed as 5a / 5b, STOPPED before slice 6

Tests only; no production line changed. Snapshot `/private/tmp/f5-pkg3-snap/s5`.
Proposed cut (a review boundary, marked by a comment line in both files; 5a alone does not
compile, its `step` calls the bookkeeping): **5a** about 408 = `vault/fleet5.rs` up to
"What follows is the bookkeeping of the replay law alone" + `vault/laws5_tests.rs` up to
"From here: the replay law and the marker cap" + the edits below; **5b** about 211 = the
rest (events, `exempt`, law 5, the cap measurement). The orchestrator had not answered the
cut when this was written; slice 6 was NOT started and `model5.rs` was NOT opened.
Edits to existing tests: `write5_tests::apply` works below 5 (an entry's rev is an
`Option`; the "insert over a held id is refused" assertion only at 5);
`merge5_tests::{identical, cases}` are `pub(super)`; two `mod` lines in `vault.rs`.

**Generator (`fleet5.rs`):**
- `BASE` = (format 4 file, its vault key), built once: three items under FIXED ids (item
  `n` = `Uuid::from_u128(n)`, its fields `16n`, `16n+1`, `16n+2`: password `f`, PIN `pin`,
  text `user`), `n` records per secret, item 2 with one record deleted at 4 (legacy stamp),
  item 3 in the trash with content. THREE items on purpose: with five the devices almost
  never met on one field and four of six replay exemptions were never needed.
- No Argon2 per device: `read` goes through the private `unlock_with_vault_key(key, false,
  None)`; `reopen(v)` = the saved file read back; `copy(v)` = struct copy in memory. The
  only Argon2 is `upgrade_format_to` (one per upgrading device).
- `Step = (what, device, other, Op)`: 0-4 `apply` (op 4 skipped below 5), 5 an attribute
  edit (title / favorite / tags: NO op of `apply` writes an attribute, found by a
  surviving mutant), 6-8 merge from another device as it is, 9 from a saved file, 10 save,
  11 upgrade. `steps(calls, len)`: `calls` is a weighted list (an op twice = twice as
  often); item and field index are 0 in two of three calls (a lineage only grows where
  devices keep writing ONE field; without this "no ancestor test" and "own pair not
  added" survived 400 cases); one call in four may set bits 6-7 (closure drops entries).
- Causality for the replay law: `events: Vec<(What, Uuid)>`, `seen[d]` = event ids device
  `d` descends from, a merge unions them, a save stores a copy. `What`: Saved,
  FieldRemoved (a write, live item), Deleted (ops 6, 7, 8 that changed the item),
  Rewritten (op 3 with bits >= 64 that changed it), Full (a history group at ten after ANY
  step), Returned (one side a tombstone and the result live, after any step, or recover),
  Purged (op 12 changed or removed it). `since(d, file, what, item)` = such an event in
  `seen[d]` minus the file's set.
- `over_the_cap()`: the DISTINCT marker revs of one item over all devices and files
  exceed 64; the walk ends there (a merge of two copies each under the cap can still
  apply it).

**Laws (`laws5_tests.rs`, default 64 cases, walks up to 64 steps, 2-4 devices):**
- 1 + 2 + 8 in one walk (`ALL` ops): at every merge step with either side at 5 both
  directions on copies are `state`-equal (header, stamps, payloads); the result is sound;
  the same peer again and the result with its own copy change nothing; after every step
  the acting device is sound (`sound`: file reads back equal; at 5 normal form, ids,
  `replaced_at <= modified_at`; below 5 `has_no_ids`). NO exemption.
- 3 + 4 (`ALL`): device 0 upgrades if it has not, N rounds of every ordered pair in
  generated orders, all `state`-equal, one more round silent. NO exemption. Measured over
  1,000 cases before the focus change: 0 rounds 35, 1 round 947, 2 rounds 18, never more.
- 12 (`STAMPED` = no op 4, no purge): per device a map `(id, modified_at) -> payload` at
  5, and the pairs of the file a merge reads count too. Op 4 and the purge change a
  record under its stamp BY DESIGN (the purge always has; not a finding of this slice).
- 5 (`WRITES` = no op 4): after every step every file saved at 5 the device descends from
  is merged into a copy; per item unchanged or `exempt`. Exemptions and their §8 sentence:
  full lineage on the current copy ("more than 32 times elsewhere"; NEVER needed, a walk
  cannot write one field 32 times); Deleted since AND (Full since OR the file's copy has a
  full group) ("an entry the limit cut can come back ... after a deletion made room");
  FieldRemoved since ("not a no-op after a field removal", item-level, covers the
  third-device variant; the law passed 1,500 cases without it and failed within 8,000); Returned since ("an edit after a
  delete brings the item back", "delete, sync, then recover"). **Two exemptions with NO §8
  sentence, reported for the owner:** Purged since (the purge keeps no marker), Rewritten
  since (an `update` closure that drops entries or re-keys them leaves no marker; W1
  decision 3). Each of these five was switched off alone and the law then
  failed (on the three-item base, before the focus on one field). Judged share measured once (1,000 cases, before the focus change): 59 % of the
  replays whose file differed from the device.
- Many losers: 11 and 15 devices each set their own value on one password at stamps
  20,000 to 20,002; N rounds; all equal, exactly ten entries of the field, silent.
- Soak at 3,000 cases: all pass (144 s for the six, 2 CPUs).

**Marker cap, measured (reading 16; pinned in
`over_the_marker_cap_an_equal_copy_changes_an_item_once_and_an_old_file_undoes_deletions`):**
1. An item with 81 markers merged with an equal copy: 64 left, `updated == 1`, stamp + 1,
   then quiet.
2. A file from before the deletions, merged in FIRST, brings nothing back, also twice (a
   marker whose entry or current value one side holds is not dropped). But those protected
   markers are the oldest: the next merge between two copies that hold neither drops them,
   and the stale file then brings back all nine records plus its current value (a loser
   beyond the lineage window, 70 changes). So the protection lasts only until the next
   merge of two in-step copies.
3. Convergence: 2-4 devices (deleter, in-step copies, one stale) in 480 random orders:
   equal within N rounds every time (one round in about 3 of 4, three at most, 4 devices),
   silent afterwards. The deleted values came back in 3 to 11 of 40 orders once an in-step
   device exists, never with only deleter + stale. Fleets where every device is over the
   cap or only their union is: 2 rounds at most.

**Mutants (scratch, `tools/mutate5.py` prints the law from the failure text, `tools/s5.py`;
9 of the dozen allowed for slices 5 + 6 are used):** attribute tie to ours -> laws 1, 3;
our record restamped -> 2, 4, 5; item tie to ours -> 1; no ancestor test -> 5; own pair
not added -> 5; no normal form after losers -> 8; theirs adopted at an equal stamp -> 1,
12, 5; cap drops held markers -> the cap test; peer items not converted -> 1.
**Lessons:** a law placed after two others in one walk never reports first (law 8 needed
its own assertion on the merged result); a surviving mutant was twice the GENERATOR's
gap, not the law's; rustfmt does not format inside `proptest!`.

## WHAT SLICE 6 NEEDS (not started; `model5.rs` still unread)

`#[cfg(test)] mod model5;` ABOVE `#[cfg(test)] mod oracle;` in `merge.rs`. Pairs from
fleet states (`Fleet` devices and saved files at 5, one id) and planted pairs through the
version 5 decoder; `five::merge_items` vs `model5::merge_items` and `merged_item` + the
`merge_from` stamp vs `model5::merge_record`, by `encode_item_plain_for(5, ..)` and
`modified_at`; keep one rev under two history groups OUT of the planted pairs (hand-made
only); report disagreements by member. Linear-work test at 10,000 fields. Three mutants
left. Then slices 7-11: history laws 6, 7, 15-17 (the fleet's events are the base for "no
value lost unless"); restore at 5; upgrade laws; probes (one pin per §8 limit: the
field-removal replay limit and the window exemption have no pin yet).
