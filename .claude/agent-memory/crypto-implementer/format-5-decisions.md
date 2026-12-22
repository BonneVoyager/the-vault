---
name: format-5-decisions
description: Format 5 build (owner go 2026-12-15) — FORMAT_VERSION = 5 since the bump of 2026-12-19 (package 4 slice 4, last entry, with STATE OF THE TREE AFTER THE BUMP; it stayed 4 until the merge and write rules existed), gate constant VALUE_ID_VERSION = 5, slice plan and order, opaque Rev newtype, the readings accepted for codec / derivation / clamp / legacy markers, independent UUIDv5 vectors, slices 1 (types), 2 (payload codec: encode_item_plain_for, total write order, reserved names) 3 (lineage::normalize on read: clamps, one per rev, ten per field, entries under a marker dropped) 4 (Rev::for_value / for_entry, enter_format_5, legacy stamp match, encoder backstop) and 5 (upgrade_format_to, parse_up_to, the interim guard format_4_rules_only) as built, a STATE OF THE TREE paragraph for whoever starts the write-rule slices, the settled None-rev rule, the W5 must-do list before any file exists at 5, the size_of-based import budget that the new members moved; write-rule slice W1 (2026-12-18: lineage::settle_write behind insert / update / set_field / set_field_named, ids stripped below 5, the no-ids assertion in serialize) with what slice W2 must know; the review fix batch (insert over a held id refused at 5, taken-rev rule, field form for entries without field_id, indexed settle_write) and a STATE OF THE TREE AT THE END OF THE WRITE RULES paragraph for the merge; write-rule slice W2 (2026-12-18: history deletion by id markers, remove_history_entry_by_rev, no local marker cap, strip/has_content/purge learn removed_history_ids) and what package 2 must know; package 3 (merge and restore, 2026-12-18): the accepted 11-slice plan, the 16 accepted readings with the six that are stated limits, slices 1 to 3 as built (item_eq clause, field_tie_bytes, merge/five.rs: winners by bytes, field rule and lineage union, ancestor or loser, marker cap), the accepted restamp rule slice 4 implements, the over-cap self-merge finding (reading 16), the two extra replay exemptions, the derived-id lesson for ancestor tests; the review fix batch (attachments follow the item winner, attribute stamps pinned by `five::raise`, ids assigned in release, six rules pinned) with the limits recorded for §8; slice 4 as built (`merge_from` dispatch and `merge_from_5`, adoption through `enter_version`, public `merged_item`); slice 5 as built (fleet generator `vault/fleet5.rs`, laws 1-5, 8, 12 in `vault/laws5_tests.rs` with their §8 exemptions and THREE that §8 does not state: purge, closure rewrite, a restamped older tombstone beating a later deletion; the marker-cap measurements); slice 6 as built (`vault/merge/model5_tests.rs`: agreement with the reference model, the one attribute-stamp disagreement, bounded 10,000-field test); the fix batch after the second merge review (2026-12-18 owner decisions: key-epoch refusal, later deleted_at of two tombstones, id-marker cap 256, with the model edits; W4, record-key gate, recorded-not-built list); slice 8 as built (restore at 5: dispatch by our version, `settle_restore` and the shared `settle_fields`, six decisions where the design was silent, the property walk measured and left to slice 9); what slices 7 and 9-11 need; slices 9, 7, 10 as built; the last fix batch of package 3 (2026-12-19: rule 1, a field-form marker also removes derived entries of that field and value, with what held means in the marker cap; law 16 legacy-stamp exemption), STATE OF THE TREE AT THE END OF PACKAGE 3 and the pre-bump checklist in eight groups; package 4 slice 1 (2026-12-19: typed `VaultError::StaleKeyEpoch`, the last nine mutators open at 5 with no rule of their own, `mutators5_tests`, the equal-epoch limit a rotation at 5 makes reachable, the one guard left in restore); package 4 slice 2 (2026-12-19: importers and copies at 5 enter only through `insert` and needed no change, `import5_tests`, the CSV cutoff and the 21 bytes per id measured, the purge reachable but without any caller, public `Item::is_current_value` in place of `lineage::is_current`, the sites outside vault-core for packages 5/6); package 4 slice 4, THE BUMP (2026-12-19: upgrade trigger, scaffolding kept and removed, where tests get a vault at 4, the retarget rule and the format 5 facts it pinned, the law 16 text-kind finding, fixtures v5-basic / v5-history / v5-meta, fuzz numbers, what packages 5 and 6 must do before this build ships)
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
- `cap_markers`: private `MARKER_CAP = 64` (**256 since the fix batch of 2026-12-18,
  see below**); cap = max(`MARKER_CAP`, `HISTORY_CAP` x (password and PIN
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

## SLICE 5 AS BUILT (2026-12-18): +619/-7, OVER the limit; cut 5a / 5b ACCEPTED by the orchestrator as a review boundary

Tests only; no production line changed. Snapshot `/private/tmp/f5-pkg3-snap/s5`.
Proposed cut (a review boundary, marked by a comment line in both files; 5a alone does not
compile, its `step` calls the bookkeeping): **5a** about 408 = `vault/fleet5.rs` up to
"What follows is the bookkeeping of the replay law alone" + `vault/laws5_tests.rs` up to
"From here: the replay law and the marker cap" + the edits below; **5b** about 211 = the
rest (events, `exempt`, law 5, the cap measurement). I stopped before slice 6 and proposed
the cut; the orchestrator accepted it and sent slice 6 in the same conversation.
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

## ADDITIONS TO SLICE 5 AFTER ACCEPTANCE (2026-12-18): +36/-1, then +46/-4

- Two named pins for the unstated exemptions (helper
  `an_earlier_file_brings_the_records_back_once`): after `clear_history` + purge, and after
  an `update` closure that clears the history, an earlier file brings both records of the
  item back, the item is stamped one past both (20,001), the same file again is quiet.
- **Law 12 and the purge: NO spec sentence allows the purge to change a record under its
  stamp** (02 names only the signature and "unchanged and still unused by the app"; 01 §4
  says the markers are "purged with item tombstones"; 02 guarantee 6 speaks of `merge_from`;
  only the doc comment of `purge_tombstones_older_than` says the item is not restamped).
  Reported as a finding. By reading, not run: below format 4 the pre-purge record can be
  put back under the same pair unnoticed; from 4 the record hash catches it.
- **SUPERSEDED 2026-12-18 by owner decision 2 (the later `deleted_at` stands; exemption
  and `What::Undeleted` removed again, see the fix batch below). As found:** a THIRD
  exemption §8 does not state, found by chance at the default case count AFTER
  three clean 3,000-case soaks (`What::Undeleted`): two tombstones meet and the one with
  the EARLIER `deleted_at` stays because it was stamped later (a strip, a 30-day expiry or
  any `update` of the tombstone restamps without moving `deleted_at`; 03 §5 "both
  tombstones" is whole-item by `modified_at`). The other device's later deletion is
  dropped, and its file from between its edit and its delete then holds an "edit after the
  delete": the item comes back LIVE with all its content, after a permanent deletion on
  one device and a deletion on the other. Identical under the frozen format 4 merge (run),
  so inherited, not a format 5 defect; pinned in
  `a_tombstone_restamped_after_a_later_deletion_lets_an_earlier_file_bring_the_item_back`.
  With the exemption law 5 passes 20,000 cases. Smallest schedule: A delete(20,000); B
  set_field(20,001), file saved, B delete(20,002); A delete_permanently(20,003); A takes B
  (unchanged); A takes B's file: item live.
- **Commit 2fa8096 was made at 21:20 (not by this agent) while this was being found**: it holds
  slices 5, 6 and the two pins but NOT the third exemption, so law 5 at HEAD fails about
  once in a few thousand cases until `fleet5.rs` and `laws5_tests.rs` are committed again.
- Lesson: with random revs a rare class survives several soaks; the persisted seed did
  reproduce (base ids are fixed). Delete `crates/vault-core/proptest-regressions/` after
  every failing run (in-crate tests keep no regression file).

## SLICE 6 AS BUILT (2026-12-18): +273/-1; the model comparison

- `merge.rs`: `#[cfg(test)] mod model5;` above `mod oracle;` as instructed, and
  `#[cfg(test)] mod model5_tests;` between them: the tests live in
  `vault/merge/model5_tests.rs`, NOT `vault/model5_tests.rs`, because `mod model5` is
  private to `merge` (a sibling of `merge` cannot name it). `model5.rs` not edited.
  `laws5_tests::ALL` is `pub(super)`.
- `differing(real, model) -> &'static str`: "modified_at", or the one member whose
  take-over from the model closes the byte difference (history, removed_history_ids,
  removed_history, removed_fields, fields, attribute stamps), else "more than one member".
- `agree(ours, peer)`: per shared item `five::merge_items` vs `model5::merge_items`, and
  the record of `copy(ours).merge_from(peer)` vs `model5::merge_record`; an item of a vault
  below 5 goes to the model through `forget_ids` + `enter_format_5`.
- Fleet pairs (every merge step of a walk with either side at 5) and planted pairs
  (`planted(stamped)`, read back through the version 5 decoder, in two copies of a static
  format 5 vault `FIVE`). Kept out of the planted pairs, with comments: one rev under two
  history groups (rev `n` belongs to field `n % 4`), and an attribute stamp only one copy
  stores (both copies stamped or neither).
- **Result at 3,000 cases: full agreement**, item merge and record: about 62,000 item pairs
  from fleets (31,600 with two different copies), 3,000 planted pairs (1,700 both live).
- **One disagreement found, by member "attribute stamps"**, pinned in
  `an_unstamped_attribute_that_wins_is_written_with_its_stamp_and_the_model_leaves_it_out`:
  when the copy that wins an attribute stores no stamp for it, sits at the greater
  `modified_at`, and the losing copy stores one, `five::pick` writes the effective stamp
  out (the frozen 03 §5 behaviour, pinned by
  `what_format_5_leaves_alone_merges_as_the_frozen_rules_do`), the model leaves it
  unwritten. Same meaning (01 §4), other bytes, hence other record: the merge stamps the
  result one later where the model adopts the newer record as it is. My reading: the merge
  is right by design §4 ("unchanged" outside the tie rule); 03 §5 states only who wins, so
  the recorded stamp wants a spec sentence. Reachable only from an item never written
  since before 2026-10-31 on one side. Neither side was changed.
- Linear work: `ten_thousand_conflicting_fields_merge_in_bounded_time`, a bounded smoke
  test (85 ms in a debug build, limit 5 s), NOT an operation count: stops quadratic work
  of 50 ns a step or more, a tighter loop passes.
- Mutants (the last three of the dozen): derived copy recorded although held -> fleet
  pairs, "history"; lesser field bytes win a one-rev tie -> planted and fleet, "fields";
  loser at its own stamp -> both, "history".
- Checks on the final tree: vault-core 833 / 16 skipped, 854 with `sync`; non-UI workspace
  1,542 / 18 skipped; vault-app tests compile; ledger 560/560; clippy; fmt. The new tests
  add nothing measurable to the suite's wall time (slowest 3.0 s, the suite is bounded by
  one 43 s test).

## FIX BATCH AFTER THE SECOND REVIEW OF THE MERGE (2026-12-18): +304/-89, seven files

Three OWNER DECISIONS of 2026-12-18 that change rules at 5 (the frozen path is untouched,
`merge.rs` not edited at all), then the review's fixes. Snapshot for the numstat:
`/private/tmp/f5-fix2-snap/src`.

**Decision 1, key rotation (review W1).** `merge_from_5` refuses, right after the vault id
check and before anything else, a pair whose versions differ while the side at the GREATER
version carries the LESSER `key_epoch`, in both directions:
`ours_at != peer_at && ours_at.cmp(&peer_at) == peer_epoch.cmp(&ours_epoch)`.
`VaultError::Malformed(five::STALE_KEY_REFUSAL)` (a `pub(crate)` const, text "the vault at
the newer format version holds the older key; upgrade the rotated vault first"); NO new
public variant. Why: version ranks before the epoch in the header tuple, and 5 is the first
bump a device can make without the rotated key. Stricter reading chosen: the check asks
for no header stamp and precedes the reading-11 refusal. The rotated device upgrades
itself, then wins by the epoch whatever the stamps. The state is reachable in tests with
no guarded call: `rotate_vault_key` at 4, the stale device `upgrade_format_to(5)`.
**Open, for the owner / vault-sync:** the refusal is recognisable only by its text; a
caller that must react ("upgrade first") wants a variant. The public doc of `merge_from`
(`merge.rs`, frozen file) does not mention it: bump list.

**Decision 2, tombstones (review W2).** In `five::merge_items`, after the whole-item
choice: when BOTH inputs are tombstones `result.deleted_at = max` of the two. The winner
is still chosen by `item_winner` (stamp, then payload bytes); a result that is neither
side's record is restamped like any other (stripped 20,003 against deleted 20,002 ends at
20,004 on both sides, same bytes). Tombstone against live is unchanged and reads
`deleted_at >= other.modified_at` (03 §5). `What::Undeleted` and its law 5 exemption are
gone; the pin is now
`a_tombstone_restamped_after_a_later_deletion_keeps_that_deletion_and_the_item_stays_deleted`
(no restamp / `delete_permanently` / `expire_deleted`; a saved file and a stale third
device both leave the item deleted). Law 5 without the exemption passed 3,000 cases once;
by the argument (a file saved before its device's delete has `modified_at` at or below
that `deleted_at`, and the merged tombstone carries at least that) the class is closed,
but a rare class survived three soaks before, so 3,000 is not the proof.
Side effects to state in 03 §5: the trash retention of a tombstone taken whole runs from
the later deletion; `merged_item` (unstamped) of two differing tombstones at ONE stamp can
show a stripped shell with `modified_at == deleted_at`, which `is_trashed` reads as in the
trash, while the saved record is one later and is not (hand-made or exact-tie only).

**Decision 3, marker cap.** `five::MARKER_CAP = 256` (was 64); formula unchanged
max(256, 10 x (password and PIN fields + 1)); field and attachment marker caps stay 64.
The second arm of the formula now needs 26 secret fields (270). Test revs past one byte:
`Rev::from_bytes(u128::from(n).to_be_bytes())`. The over-cap measurement keeps its shape
with 262 values instead of 70 (the excess is 17 as before: 273 against 256), 0.7 s.
`fleet5::over_the_cap` reads 256 (a 64-step walk never gets there now).

**Decision 4, the model (`merge/model5.rs`, the one sanctioned edit):** constants at
lines 28-31 (`SIXTY_FOUR` keeps the field and attachment caps, new `ID_MARKER_FLOOR =
256`), the two-tombstone arm at 99-108 (`deleted_at: Some(a.max(b))` over the winner),
the cap line 280, and its own cap test at 735-746 (264 markers, `wide(n)` revs), which
could not pass otherwise. The quoted design sentence still says 64. Comparison at 3,000
cases: full agreement.

**Review fixes.**
- W4: "unchanged" is decided AFTER `raise`, on the record as saved: `kept = !tie &&
  same_record(ours, merged)`, `verbatim` as before, raise iff `!(kept || verbatim)`, then
  `same_record(ours, merged)` -> unchanged. Same decisions below `u64::MAX`; at it the side
  whose record wins a tie reports nothing.
- The record-key gate for a peer-only item is `peer_keys_bound` alone: the frozen
  `|| !our_keys_bound` is UNREACHABLE at 5 (ours below 5 has adopted a format 5 header by
  then; ours at 5 binds) and was an equivalent mutant. Behaviour unchanged; reported.
- N1: `merged_item` doc names the pinned attribute stamps.
- W3 tests (all pass, not mutation-tested by me): `merge_from5_tests`
  `the_upgrade_of_a_device_on_the_old_key_cannot_undo_a_rotation` (refusal both ways,
  then epoch outranks a LATER stamp, `key_epoch`, key, header extras, `kdf_extras`
  adopted), `record_keys_and_the_report_follow_the_rules_of_the_frozen_path` (v2-meta
  peer with planted keys: never taken, no difference, ours kept; tie to key bytes; strip
  removes keys and counts `deleted`; peer-only item brings keys; only-ours `unchanged`),
  `at_the_last_stamp_the_side_whose_record_wins_a_tie_reports_no_change`;
  `merge5_tests` `field_and_attachment_markers_keep_the_stamp_rule_and_the_caps_of_format_4`
  (A must be the item winner by `modified_at += 1` so that the holder is the LOSER).
- Planted-pair exclusion pinned: `model5_tests::agree` asserts on every pair (fleet and
  planted) that a value id names one field, as an entry's id and as a current one.
- Fuzz `merge_pair`, 120 s: 17,026 runs, no crash. It reaches ONLY the frozen format 4
  merge (through the dispatch's version test): `upgrade_format_to` and `parse_up_to` are
  private, so no outside crate can hold a vault at 5. Covering `five::merge_items` needs a
  `#[doc(hidden)]` entry behind a cargo feature (or the bump); not built.
- Checks: vault-core 837 / 16 skipped, 858 with `sync`; non-UI workspace 1,546 / 18
  skipped; vault-app tests compile; ledger 560/560; clippy; fmt; 44 law, walk and model
  tests at 3,000 cases (164 s).

**RECORDED, NOT BUILT (bump list and spec sentences owed):**
- vault-sync `synced/attachments.rs:634` must take the REFERENCE, not only the id, from
  `merged_item` (at 5 the item winner's copy of a reference both sides hold is kept).
- Adoption of 5 by merge drops a Touch ID slot even when it was enrolled after the peer's
  upgrade: the app must offer re-enrolment.
- The purge must get NO caller before a fleet-wide rule exists: each purge is undone by
  the next merge with an unpurged copy (markers back, restamp), on every cycle.
- vault-sync must handle the key-epoch refusal (upgrade the rotated vault, then merge).
- Spec sentences: 03 §5 the key-epoch refusal, the later `deleted_at` of two tombstones,
  the unstamped attribute whose stamp is written out, the item winner's attachment copy;
  02 the purge (changes a record under its stamp); design §8 the cap at 256 and what
  follows from it (one restamp against an equal copy, an old file undoes deletions once
  the cap has fired); `merge_from`'s public `# Errors`.
- Generator gaps for later slices: attachments, icon, record keys, header epoch and
  keys (no rotation in a fleet, so no refusal either: every `merge_from(..).unwrap()` of
  `fleet5` relies on that), a full lineage window, same-id field re-add.

## SLICE 8 AS BUILT (2026-12-18): RESTORE AT 5; +423/-34, over the limit, cut 8a / 8b proposed

Built on the uncommitted fix batch above; slice 7 (history laws) was NOT in the tree.
Snapshot for the numstat was `/tmp/slice8-snap.*/vault-core` (gone after a reboot). Cut
proposed as a review boundary: 8a rules +148/-34 (six files), 8b tests +275
(`vault/restore5_tests.rs`).

**Dispatch (`restore.rs`).** `at_5 = self.header.format_version >= VALUE_ID_VERSION`; OUR
version alone decides. Ours below 5: `backup.format_4_rules_only()?` first (so a backup at 5
is `UnsupportedVersion(5)`, nothing changed, reading 12), then the frozen path. Ours at 5:
each backup item goes through `merge::five::entering(backup version, item)` (now
`pub(crate)`; forget_ids + enter_format_5 for a pre-5 backup, borrowed at 5) BEFORE
`newest_stamp` and every arm, the shell-copy arm included. `restored_item` got a seventh
parameter `at_5` and was split WITHOUT touching a line of the frozen text: the history block
is now `restored_history(item, ours, t) -> Millis`, the attachment block
`restored_attachments(..)`; at 5 `lineage::settle_restore(&mut item, ours)` replaces the
history block and `written = t`. Vault id / key checks, `take_keys`, `current_refs`, the
`delete`-at-`t` arm, the untouched shell and `same_content` are the frozen code at every
version (`delete` touches no id, pair, entry or marker, so that arm needs nothing).

**Rule (`lineage.rs`).** The field loop of `settle_write` is now `settle_fields(fields,
history, before, marked, value_of)`, shared by the write and the restore (the design says
"a restore that replaces such a value does the same"). `settle_restore(item, ours)`:
union ours' entries, id markers and legacy stamps into the stamped backup item,
`normalize`, then `settle_fields` against `ours` with `marked` / `value_of` read from the
UNION, new entries appended, `normalize`. Consequences, each pinned by a named test:
- changed value: fresh random rev (neither ours nor the backup's), `prior` = ours' prior +
  (our rev, our FIELD stamp); replaced value recorded at `t` (= the field's new stamp) under
  our rev when OUR copy's kind keeps history;
- unchanged value: OUR rev and prior (the backup's are ignored even when its rev differs);
- field ours does not hold: fresh rev, empty prior (reading 13);
- marker on the replaced rev in EITHER copy (the union), or the rev names another value in
  the union history: entry under a fresh rev;
- entries keep their ids; markers keep `removed_at`; no stamp walk; no marker cap (as in a
  write; the cap is the merge's, so a restore can leave up to the sum of both lists).

**Decisions where the design was silent (reported; the owner can overrule).**
1. A copy of ours IN THE TRASH counts as held: the per-field rule applies, as the frozen
   restore records a trashed copy's replaced values. The orchestrator's proposed reading
   was "not held live -> all fresh revs, entries under fresh ids"; NOT taken, because a
   third device that still holds the item live with a rev ours descends from would be
   recorded as a concurrent loser at `t` instead of being an ancestor.
2. Ours a stripped shell or absent: every field is "not held" (fresh rev, empty prior);
   the backup's entries and markers come AS THEY ARE, ids included. Entries are never
   re-keyed: §4 says "entries and markers are unioned", an entry's id is its identity on
   every device, and a fresh id would let a peer's marker miss it (a deleted record back)
   and double every entry a peer still holds.
3. Backup in its trash: same field rule, `deleted_at = modified_at = t`. Backup shell or
   absent: frozen arms, lineage untouched. Ours absent + backup shell: the converted copy.
4. Second restore of one backup: no value changes, so every rev, pair, entry and marker
   stays (the first restore's record keeps its `replaced_at`); item, field, attribute and
   field-marker stamps move to the next `t`; `unchanged` counts it.
5. `prior` gains the pair at our field's OLD stamp (as a write does), not at `t`.
6. The other-key gates are unchanged at 5; reachable by `rotate_vault_key` at 4, then
   `upgrade_format_to(5)`, backup = the pre-rotation file read at 4.

**Tests** `vault/restore5_tests.rs`, 11, each ending in `write5_tests::check`.
`write5_tests` now exports `four()` (the format 4 file `five()` was upgraded from, static
`RICH`; `rich()` makes a NEW vault id on every call, so two calls are two vaults) and
`field / rev / fresh / history / values / check / marked`. The guard table in
`format5_tests.rs` holds ten calls (three attachment-ref calls, `change_password`, two
`try_add_enclave_slot*`, `remove_slot`, three rotations) plus the panicking
`add_enclave_slot`, and no restore; its "format 4 vault refuses a backup at 5" lines moved
to `restore5_tests`. Not mutation-tested (the reviewer does it at the end of the package).

**The property walk was written, measured and TAKEN OUT for size (slice 9 owns it).**
Shape: `Fleet::new(3, skew)`, `steps(ALL, 48)`, skip when `over_the_cap()`; for every
device at 5 and every `fleet.saved` file with that `device_id` (files at 4 and at 5):
`copy(device)`, restore with `SameKey` at 30,000, assert `settled`, the current values
(state, field id, kind, value) of every item the file holds live or in its trash equal
the file's, then `merge_from(device)` and the current values are unchanged. Measured at
1,500 cases, 12 s: 2,208 restores (964 from a format 4 file), 1,700 restored / 255 revived
/ 582 trashed / 2,597 unchanged items, no failure, and the merge reported `!changed()` in
all 2,208: the STRONGER law ("merging the pre-restore state changes nothing at all") held
everywhere measured and is the one slice 9 should assert, with `over_the_cap` as its only
exemption until something shows otherwise. Needs `settled` exported from `write5_tests`.
Its text was left at `/tmp/slice8-snap.oHYjC9/restore5_tests.with-walk.rs` (outside the
repository, lost at a reboot; the description above is enough to write it again).

**Checks:** vault-core 848 / 16 skipped, 869 with `sync`; non-UI workspace 1,557 / 18
skipped; vault-app tests compile; ledger 560/560; clippy; fmt. `tests/restore.rs` (the
frozen restore's 55) passes unchanged.

## WHAT SLICES 7, 9-11 NEED (not started)

Restore laws for slice 9, beyond the walk above: a restore by a device that is NOT the
file's writer (non-ancestor backup); the restored state against a THIRD device's state
stamped before `t` (values of restored items stay, history only gains); a deleted entry
never returns through a restore, under any rev, on the fleet (the events of `fleet5`);
restore then replay of any earlier file; two restores in a row = one plus stamps; the
other-key restore needs a rotation in the fleet, which the generator does not have.

History laws 6, 7, 15-17 on the fleet (the events of `fleet5` are the base for "no value
lost unless ..." and "a deleted entry never returns"; both must carry the purge and the
closure rewrite; `Undeleted` no longer exists). Upgrade
laws on fleets (two upgrades equal; `up(S1) + up(S2)`; adoption = upgrade). Probes: one
pin per §8 limit; the field-removal replay limit and the window exemption have no pin
yet. Open for the owner: the two unstated replay exemptions (purge, closure rewrite), the
purge without a stamp, the attribute-stamp sentence, the marker-cap text.

## SLICE 9 AS BUILT (2026-12-18): upgrade + restore laws; tests only, +364/-1

Snapshot `/private/tmp/f5-s9-snap`. New `vault/upgrade_laws5_tests.rs` (356 lines, 3
proptests + 3 pins); `fleet5::Fleet::descends(d, file)` (+5); `laws5_tests::sound` made
`pub(super)`; `mod` line in `vault.rs`. No production line changed.
- **Laws 9-11, one walk** (`ALL` minus op 11, 2-4 devices at 4, then S1 = device 0, S2 =
  device 1). Law 9: `up(copy(S))` and `up(reopen(S))` at one stamp equal to the byte once
  the slot nonces + wrapped keys are copied over (`same_header_but_the_wrapping`), items
  equal at another stamp too. Law 11: `S + up(S)` has `state ==` the peer (header adopted
  WITH its wrapping), report `header_updated`, 0 added/updated/deleted; reverse quiet.
  Law 10: `up(S1)+up(S2)` items == `up(S1)+S2` items, whole state == `S1+up(S2)` (up(S2)
  at the later stamp, so its header wins both); same from S2's side. No exemption.
  Coverage at 300 cases: legacy stamps beyond the base's one in 163, tombstones beyond
  base 65, field markers 113, S1 != S2 in 257.
- **Law 13 (the slice 8 draft, extended)**: every device at 5 x every saved file (ANY
  writer, 4 or 5): sound; backup's current values (state, title, favorite, tags, fields)
  for items live/trashed in it; every replaced value of a history-keeping field of OURS is
  its field's newest entry at the item's stamp; `!merge_from(pre).changed()`; every device
  and file merged both ways keeps each item stamped >= T. Exemptions (restore doc "What
  the stamp guarantees", §8 says nothing on restore): items not written by the restore
  (purged shells), `traceable` (fields only; no attachments in the fleet), `over_the_cap`.
  300 cases: 1,370 restores (627 from 4), 587 with a record at t, 11,723 judged pairs whose
  copy differed. Never failed.
- **Law 14**: phase 1 at 4 (op 11 dropped), device 0 upgrades, phase 2 `steps(ALL, 48)`;
  1-8 files at 4 THAT d DESCENDS FROM; genuine (non-derived) entries all kept, second pass
  quiet + sound. Taking every file at 4 fails at once (concurrent edit after a delete,
  whole-item rule; not a replay). **FINDING (soak, 1 in 3,000):** an `update` closure that
  re-keys entries makes derived entries genuine at old stamps; the file brings the derived
  copies back (two per value) and a full group cuts the lowest re-keyed ones. Not in §8;
  same class as law 5's `Rewritten` exemption; exempted narrowly (`since(Rewritten)`) and
  pinned `an_update_closure_that_re_keys_entries_lets_a_pre_upgrade_file_push_them_out`
  (5 sets at 4, re-key at 5: six values twice, both `a` cut, +1 restamp, then quiet).
- Pins of §6: deleted at 4 + not-synced device -> `b` returns once (field form not marked
  by a legacy stamp), quiet after, stays gone after a delete at 5; deleted at 5 -> never.
  Own pre-upgrade file -> `prior == [(Rv(b), 2000)]`, updated 1, stamp +1, then quiet.
- Wall time added to `cargo nextest run -p vault-core`: ~0.3 s (49.1 -> 49.4). Soak 3,000:
  all six pass, 69 s. Laws 9-11 case default 48, restore 32, law 14 48.

## SLICE 7 AS BUILT (2026-12-18/19): history laws 6, 7, 15, 16, 17; tests only, +619/-1, OVER

Snapshot `/private/tmp/f5-s7-snap`. New `vault/history_laws5_tests.rs` (589 lines: one
proptest judging all five laws + 3 finding pins); `fleet5.rs` +30 (`when(what, item)`,
`knows(d, event)`, `set(d, op, value)` = op 1 with a caller value + `note`);
`laws5_tests::exempt` pub(super); `mod` line in `vault.rs`. No production line changed.
**Cut proposed (review boundary, marker comment at line 305):** 7a = laws 6-7 + observer +
law 7 pin (~337); 7b = laws 15-17 + two law 15 pins + fill prefix (~282). The proptest is
shared (its law 6/7 lines belong to 7a); 7a alone does not compile, as with 5a.
**Observer design (keep):** every write of ops 1/2 gets a UNIQUE text `w{n}` (the walk's
three values make "was it kept" unanswerable); judged values = written at 5 to a
password/PIN. Deletions recorded per vanished entry (field, value, rev, event, step);
`update` closures (op 3) that drop entries count as deletions WITHOUT a marker (never
judged by law 7, but excluded from law 16). `again` = a deleted value current again on a
device that `knows` the deletion event. `whole` = a merge step that changed an item where
either side was a tombstone. CALLS exclude op 0 (insert over a held id at 4 replaces the
item, no event) and op 4. `fill` (half the cases): device 0 upgrades, writes 11 values,
saves, before the walk; without it law 17 judged 0 (full groups ~1 in 100 walks).
**Exemptions, each with its sentence:** law 6: `crowded` (some state held ten OTHER
entries of the field stamped >= the write stamp; "ten other entries ... rank above it";
item-level `Full` judged only 75 of 3,800, do not use it), Returned/Purged/final tombstone
(whole-item), field removed or kind changed anywhere (reading 14, §8 removal + text
sentences), deleted by value (§8 "deleted on one device and replaced on another"),
window, Rewritten. Law 7: again, Rewritten ever, `whole` after the deletion (§4 whole-item
"markers included", reading 15: found at once, a device at 4 trashed at the deleter's
stamp), Returned/Purged after, `pre_upgrade_record` (FINDING below). Law 15:
`whole_item_order` (FINDINGS below). Law 16: §8's items-without-tombstone-or-removal,
deleted values (+ the base's item 2 `a`), current value, kind differs between inputs, and
the group's distinct revs over inputs + results + LOSING INPUT CURRENT VALUES > 10 (the
soak found an intermediate loser that no input or result holds, so count those too).
Law 17: `laws5_tests::exempt`, files at 5 that the device descends from (law 14 owns
pre-upgrade files).
**FINDINGS for the owner (pinned, not in §8):**
1. Law 15, tombstone BETWEEN two live copies (no tie): A sets x 20,000, B trashes 20,002,
   C edits title 20,005: orders where B meets A first drop x. §8 states only the exact-tie
   variant. Frozen whole-item rule, so format 4 the same (not run).
2. Law 15, two tombstones at one stamp: the merged tombstone takes the later `deleted_at`
   (owner decision 2) so it is a new record, restamped +1, and beats the third copy whole;
   the A + B tie goes by payload bytes (random ids: the pin loops until the tie goes to A).
3. Law 7, contradicts §6 "so a value deleted after the upgrade does not return from a
   pre-upgrade file": B at 4 replaces `b` (history-form id, stamp-derived), A at 5
   replaces `b` (field-form id) and deletes it; only the field form is marked; B brings
   `b` back. If B upgraded first, it stays deleted.
Classified as §8 limits (no finding): law 16 cut by the limit in an intermediate merge
(twice: union count, then intermediate losers); closure drops; law 7 whole-item.
**Counters at 300 cases:** law 6 4,053 replaced value x device checks, 1,021 with no
exemption; law 7 990 judged deletions, 8,465 judged device checks (+ file replays); law
15 280 six-order triples; law 16 793 judged values; law 17 79 full groups. Soak 3,000:
4/4 pass, 93 s (the first soak failed law 16, the intermediate-loser case, fixed in the
exemption). Default 64 cases, 2.4 s; suite wall 49.5 s (49.4 after slice 9). Checks:
vault-core 858 / 16 skipped, 879 with `sync`; clippy; fmt. Not mutation-tested.
**Lesson:** a counter per law is mandatory: the first version of law 6 judged 0, the
second 75 (item-level Full); only the rank-based `crowded` gave ~1,000.

## SLICE 10 AS BUILT (2026-12-19): the probes; tests only, +455/-0, OVER (cut applied)

Snapshot `/private/tmp/f5-s10-snap`. New `vault/probes5_tests.rs` (453 lines, 13 tests) +
`mod` line in `vault.rs`. No production line changed. NOTE: the "probes I can reconstruct"
section the brief named does not exist in this file; probes were taken from design §5 and
the PROGRESS review bullets.
**Script helper (reuse it, do not rebuild):** `Script::new(names, at_5)` = named copies of
`write5_tests::five().0` (at 5) or `four()` (at 4), device ids 0xA0+n; `run("a@20000 set P
p4; b take a; a save f1")` parses `who[@clock] verb args` (verbs set/rename/kind/title/
delete (by rev at 5, by stamp at 4)/clear/trash/upgrade/save/restore/take; field P|U);
`&'static str` steps because file names become map keys. `writes(who, n, &G[..k], from)`;
`every_order(names, |order, merged|)` folds on fresh copies, all permutations up to 6
names, rotations both ways past that (11 devices = 22 orders), asserts `sound` first;
`quiet(m, names)` takes in EVERY named vault (no short-circuit: `all` stopped after the
first change and hid a real effect). rustfmt's 60-char array/call heuristics blow line
counts up: one string of steps per line is what keeps a probe at ~12 lines.
**Results:** rows 1, 2 (C1), 4 (C2), 5, 7 (W1 + both-directions bytes), 8, 9, C3, first W2
(both the field-form current value and the field-form marker of a history-form entry),
second W1 + §8 "two entries" pin: pass as designed. Row 6: ten kept in 22 orders, quiet,
and WHICH ten differs (pinned, §8). Row 3: passes for the L-58 schedules + stale device;
a device that took B's first value in between FAILS the literal expectation: `x` recorded
at 20,001 in the intermediate merge, then cut by B's ten later entries -> pinned as §8
"ten other entries of its own field rank above it" (cut iff b after both a and between).
Second W4 (720 orders): genuine kept; derived p2/p1 pushed out with four genuine (§8 pin);
re-taking the files is NOT quiet where q files met at format 4 first (the 4-merge drops
a value without a `prior` entry): history unchanged, `prior` +1, item restamped once per
file; second pass quiet -> pinned as §6 "A pre-upgrade file can also restamp an item
once, through `prior` alone". No new finding.
**Left out for size (built, all passed, saved at `/private/tmp/f5-s10-snap/probes5_10b.rs`,
needs the `remove` and `recover` verbs re-added to `run`):** row 10 every-order, probe 15
(prototype additions: `prior` on a text field = ancestor + §8 "kept nowhere" pin; current
entry refused + left by clear_history after a stale-rename win), and the §8 pins test
(clocks far apart, deleted-then-replaced-before-sync, cut entry returns after room,
field-removal replay via re-add of the same field id through `update` -> b1 recorded +
stamp+1, edit after delete / delete-sync-recover). Already pinned elsewhere, not repeated:
exact three-way tie (history_laws5), window (merge5), removed-field shared group (write5),
transitional limit (upgrade_laws5), greater id wins (merge5).
Checks: vault-core 871 / 16 skipped, 892 with `sync`; non-UI workspace 1,580 / 18; ledger
560/560; vault-app compiles; clippy; fmt. Probe file wall time ~2.7 s.

## LAST FIX BATCH OF PACKAGE 3 (2026-12-19, after the final review: ship with warnings, no critical, 24 of 25 mutants killed)

Snapshot `/private/tmp/f5-fix4-snap` (sources + this file before the batch). Six files,
+293/-73 (numstat against the snapshot); `merge.rs`, `restore.rs`, `fleet5.rs` and every format 4 path
untouched. The reviewer's prototype was at `/private/tmp/f5-final-review/proto/` (four
files; it changed 6 + 10 + 4 lines of production/model code and two test lines).

**RULE 1 AS BUILT (reviewer's recommendation; OWNER CONFIRMATION PENDING; one marked block
"RULE 2026-12-19" in `lineage::normalize_history` plus `named` in `five::cap_markers`, so it
can be reverted by deleting those two blocks, `model5::value_form` and its two uses):**
in step 1 of `normalize_history` an entry `h` is ALSO dropped when
`h.rev` is derived (`Rev::is_derived`) AND `h.field_id == Some(f)` AND
`Rev::for_value(f, h.value)` is the `rev` of a marker in the item's `removed_history_ids`.
The hash is computed only when the item holds at least one marker with a derived `rev`
(`by_value`), so an item without derived markers pays nothing. Never touched: an entry
with a random id, an entry without `field_id`, an entry without a `rev`.
- Why: `deletion_marks` marks the entry's own id + the field form of its value; a device
  that replaced the same value BEFORE its own upgrade holds that value under a history-form
  id of its own stamp, which no marker named, so the value returned (finding 3 of slice 7,
  against §6). Now it stays deleted in every order, through a third device, and through a
  restore of the stale device's file (`settle_restore` ends in `normalize`).
- **"Held" in `five::cap_markers` now means:** the marker's `rev` is (a) a field's current
  `rev` on either INPUT, or (b) the `rev` of a history entry on either input, or (c) NEW:
  `Rev::for_value(field_id, value)` of a history entry on either input that has a DERIVED
  `rev` and a `field_id`. (c) is the case the rule relies on: the input that still holds
  such an entry holds no marker for it (or it would not hold it), the other input holds
  the marker, and without (c) a merge over the cap dropped the marker in the very merge
  that used it. Computed only past the early return (item over the cap). The residual is
  the old one: once no input holds such an entry the marker is droppable, and a later
  stale file brings the value back.
- Model (`merge/model5.rs`), lines changed: the cap comment (now quotes 256 and states
  the rule; the DESIGN FILE §4 still prints 64, outside this crate), `in_use.extend(..
  value_form ..)` in the cap, new `fn value_form(item_id, entry) -> Option<Rev>`, and
  `by_value` in `history_normal_form`. Nothing else.
- Consequences to state in §6/§8 (not pinned beyond the unit test
  `lineage::tests::a_field_form_marker_removes_the_derived_entries_of_that_field_and_value`):
  deleting ONE pre-upgrade record of a value at 5 removes EVERY derived record of that
  value in that field on the same device at once (two uses before the upgrade = both go);
  deleting a derived entry WITHOUT `field_id` marks the field form under every live
  password/PIN field not holding the value, so derived records of that value under those
  fields go too.
- Two residuals, pinned in `history_laws5_tests`:
  `a_record_deleted_while_its_value_is_in_use_returns_from_a_pre_upgrade_record` (no
  field-form marker is written while the value is current; N6 of the write-rule batch is
  the same family) and `a_new_use_of_a_deleted_value_is_swallowed_from_a_device_still_at_4`
  (a new use at 4 after the deletion is a derived record; at 5 it has a random id and stays).
- Tests: the finding pin became
  `a_value_deleted_after_the_upgrade_stays_deleted_on_a_device_that_replaced_it_before_it`
  (three shapes: B at 4; B upgraded first; BOTH replaced at 4 at different stamps with no
  write at 5), `pre_upgrade_record` and the law 7 exemption are gone (`Deletion.rev` too),
  cap case added to `merge5_tests::id_markers_are_capped_..` (derived entry holds the
  field form, a random-id entry does not).

**Law 16 (flaky, ~1 default run in 50-100):** `recorded` now also leaves out a value that
has an entry of the group at a stamp some INPUT holds in legacy `removed_history`. Pin
`a_legacy_stamp_on_another_fields_record_lets_the_merge_order_decide`: D0 sets the PIN at
10,001 and deletes that record at 4; D2 sets the password at 10,001; all upgrade; `b` is
recorded exactly in the four orders where D0 is not merged last (`order[2] != 0`): where
D1 met D2 first, `b` was held (nothing recorded) and became an ancestor through `prior`,
then D0's stamp removes the record. §6 transitional, not a merge defect. The reviewer's
seed (`/private/tmp/f5-final-review/regressions-repo2/`) was replayed once from a
temporary `proptest-regressions` directory and passes; no regression file is kept.

**Other items:** `settle_restore`'s `value_of` survivor killed by a third case in
`restore5_tests::a_value_replaced_under_a_marker_of_either_copy_..` (our current rev names
ANOTHER value through a planted entry; checked once by hand that emptying `value_of` fails
it). Law 15 `near` now excludes only DIFFERING copies (`!identical`). Laws 6 and 7:
`Rewritten` counts only SINCE THE WRITE of the value (`Observer.rewrites` = number of
`Rewritten` events of the item when the value was written). DECISION: law 7 is NOT
narrowed to "since the deletion" as asked: a closure that re-keys the record on one device
BEFORE another device deletes it (the deleter's own past included) still lets the stale
copy return, so that reading would be flaky; no closure before the write can touch the
value's record, and a closure can never clear a marker (`settle_write` takes markers from
`before`). Section comment and the "(not run)" pin comment reworded (the reviewer ran the
tombstone-between-live-copies shape at format 4: identical six-order pattern).

**Checks:** vault-core 875 / 16 skipped, 896 with `sync`; non-UI workspace 1,584 / 18
skipped; vault-app tests compile; ledger 560/560; clippy; fmt; all 188 in-crate tests at
3,000 cases (251 s, the commutativity law alone 250 s), the history-law proptest a second
time at 3,000 (100 s); fuzz targets build, `inner_payload` 120 s: 108,839 runs, no crash
(the target decodes at version 5 too, so it covers the changed normal form). Not
mutation-tested, but for the one `value_of` survivor.

## STATE OF THE TREE AT THE END OF PACKAGE 3 (2026-12-19; start here for package 4 and the bump)

- `FORMAT_VERSION` = 4. A vault at 5 exists only in in-crate tests (`upgrade_format_to`,
  `parse_up_to` private). The frozen format 4 merge and restore are byte-for-byte what
  they were before package 3.
- At 5 everything is built in vault-core: codec, read normal form (`lineage::normalize`,
  now with rule 1), derivation, upgrade, write rules (`settle_write`), deletion by id
  markers, item merge (`merge/five.rs`) and `merge_from_5` (adoption of a 4 peer, key-epoch
  refusal `STALE_KEY_REFUSAL`, `MARKER_CAP` 256), restore (`settle_restore`), reference
  model (`merge/model5.rs`, another agent's; edit only what a rule needs).
- In-crate test files: `format5_tests`, `write5_tests`, `merge5_tests`,
  `merge_from5_tests`, `fleet5` (generator), `laws5_tests` (1-5, 8, 12),
  `merge/model5_tests`, `restore5_tests`, `upgrade_laws5_tests` (9-11, 13, 14),
  `history_laws5_tests` (6, 7, 15-17 + pins), `probes5_tests`. 188 in-crate tests.
- OPEN WITH THE OWNER: rule 1 (confirm or revert); the two-tombstone later `deleted_at`
  restamp consequence; the tombstone between two live copies (frozen rule, same at 4); the
  restore decisions of slice 8; the unstated replay exemptions (purge, closure rewrite).
- Not built, by decision: everything in the checklist below.

## PRE-BUMP CHECKLIST (eight groups)

NOTE: the reviewer's own checklist text was not among the files this agent was given
(only its group names and the items the orchestrator listed); what follows is assembled
from that brief and from the lists recorded earlier in this file. Check it against the
reviewer's report (PROGRESS.md, final review of package 3) before relying on it.

1. **Rules that freeze at the bump** (each needs the owner's yes, because a file at 5 in
   the wild fixes them): rule 1 above; hashed names and the UUIDv5 vectors; the None-rev
   rule; later `deleted_at` of two tombstones; whole-item rule with a tombstone between
   live copies; `MARKER_CAP` 256 and no cap on write; key-epoch refusal; the six restore
   decisions (slice 8); `prior` cap and the "beyond the window" rule; clamp rules (N3).
2. **vault-core:** a TYPED error for the stale-key refusal (today a `Malformed` text,
   `STALE_KEY_REFUSAL`) and the `merge_from` `# Errors` text; `merged_item` still answers
   for a pair `merge_from` refuses; public `merge::merge_items` / `item_eq` take no version
   (precondition 2 above); the 12 calls still guarded at 5 (attachments etc.); the W5 list;
   public `upgrade_format` to 5 and `parse` accepting 5; the purge gets no caller until a
   fleet-wide rule exists; then `FORMAT_VERSION` = 5.
3. **Fixtures and fuzz:** v5 fixtures under `tests/fixtures/` (+ the v4-empty one); a
   fixture-level derivation vector computed OUTSIDE the crate; `tests/common` and the fuzz
   targets seal with the file's version; `merge_pair` must reach `five::merge_items`
   (today only the format 4 merge); rerun `vault_parse`, `inner_payload`, `merge_pair`.
4. **vault-sync:** the refusal must be handled in `merge_in`, `merge_conflict` and
   `adopt_reverified` (`reconcile.rs:1269` DEADLOCKS on the refusal when ours is the stale
   upgrade); way forward confirmed by the reviewer: upgrade the rotated copy with the
   password, then fold the stale one in. `synced/attachments.rs:634` must take the
   reference from `merged_item`; version-aware `merge_items` / `item_eq` calls.
5. **App and CLI:** history deletion through `remove_history_entry_by_rev`
   (`state/edit.rs:723`, `:1251`; the current-value refusal must not abort a Save); Touch
   ID re-enrolment after an upgrade or an adoption by merge; `vault upgrade`; release note
   "created by a newer version"; no purge caller.
6. **Text owed:** design §4 cap 64 -> 256; §6 rule 1 with its two residuals and the two
   consequences above; §8: the two-tombstone restamp lifting a merged tombstone past a
   third copy (widen the three-way-tie sentence), "current values agree only for items
   with no tombstone in any input", restore into a stripped or absent copy re-recording a
   stale device's ancestor value at `t` once, the cap consequences, the legacy-stamp
   order limit of law 16, purge and closure rewrite as replay exemptions; 03 §5 (refusal,
   two tombstones, unstamped attribute stamp, winner's attachment copy); 02 (purge).
7. **Tests:** helpers that replace by insert move to `update` or a version 4 vault (list
   in the write-rule fix batch); generator gaps (attachments, icon, record keys, rotation,
   full window, same-id re-add); the probes left out of slice 10 (saved by the
   orchestrator as `f5-keep/probes5_10b.rs` in the chat scratch directory); a pin for the
   refusal paths once typed.
8. **Process:** owner decisions first, then the bump as its own slice with fixtures; the
   `bug-hunter` run before the owner commits; fuzz on its triggers; one soak at 3,000
   cases per batch (law file alone twice when an exemption changed); `cargo clean` when
   `target/debug/deps` passes ~100k files; never a Rev or a value in a message.

## PACKAGE 4, SLICE 1 AS BUILT (2026-12-19, on 576820d): +280/-90, ten files

Owner decisions of 2026-12-19 that came with the brief: RULE 1 (the `RULE 2026-12-19`
block in `lineage::normalize_history`) is CONFIRMED and stays; a typed stale-key error
was wanted. `FORMAT_VERSION` is still 4; the public parser still refuses 5.

**A. `VaultError::StaleKeyEpoch`** (unit variant, no payload; `error.rs`). Display text,
pinned in `merge_from5_tests::the_upgrade_of_a_device_on_the_old_key_cannot_undo_a_rotation`:
"merge refused: the vault at the newer format version holds the older key; upgrade the
rotated vault first". Returned by `merge_from_5` exactly where the `Malformed` text was;
`STALE_KEY_REFUSAL` is gone. `# Errors` of `merge_from` and one line in 02 (under the
`merge_from` signature) name it. NOT in the 01 §7 listing yet (text owed; the module doc
of `error.rs` says so). No `match` on `VaultError` anywhere in the workspace, the ledger
or the fuzz crate is exhaustive (all end in a catch-all or are `if let` / `matches!`), so
no downstream arm was added and nothing downstream changed behaviour: the variant reaches
the user as `SyncEvent::Error` text / `sync::error_text` today.

**B. The nine guards are gone; none of the calls needed a rule at 5** (design §3: header,
key slots, attachments unchanged). Reasons, also in the doc of `format_4_rules_only`:
- `add_attachment_ref`, `remove_attachment_ref`, `replace_attachment_refs`: they write
  references, their markers, the icon and stamps only, like `delete` / `recover`. DECISION
  (simplest reading): no `settle_write` and no `lineage::normalize` call. The item stamp
  only rises and the normal form bounds its members from above by that stamp, so a
  normal-form item stays one. `settle_write` would be a no-op costing a clone.
- `change_password`, `try_add_enclave_slot*` (+ the panicking twins), `remove_slot`: header
  only; `new_slot` / `slot_aad` take the header's version, so a slot is wrapped for 5.
- the three rotations: `stage_rotation` keeps the version from 4 up, so 5 stays 5 and
  `commit_rotation` never calls `enter_version`; items are untouched in memory and
  `serialize` seals them with `encode_item_plain_for(5, ..)`. When `FORMAT_VERSION`
  becomes 5, a rotation from BELOW 4 lands on 5 through `enter_version` (conversion
  included); a vault at 4 stays at 4 when it rotates.
- `format_4_rules_only` stays for ONE caller: `restore.rs`, a backup at 5 into a vault
  below 5 (a real rule; `restore5_tests::a_vault_below_5_refuses_a_backup_at_5_..`).

**Tests** (`vault/mutators5_tests.rs`, three; helpers `check` = `settled` + `reopen` by
key + second save, `rest` = each item's format 5 payload without references, attachment
markers, record stamp and device, so it holds every value, `rev`, `prior`, entry and id
marker): `attachment_references_are_added_swapped_and_removed_at_5_and_no_id_moves`,
`the_slot_calls_and_a_password_change_at_5_write_the_header_only`,
`a_rotation_at_5_keeps_the_version_and_every_id_and_wins_the_header_merge` (all three
entry points in one loop). The guard table in `format5_tests` became
`upgrade_format_leaves_a_vault_at_5_as_it_is`. `write5_tests::settled` is `pub(super)`.
In-crate tests: 191 (was 188).

**Pinned, for the owner (no rule changed):** with rotations open at 5 a pair at
DIFFERENT versions and EQUAL epochs is reachable: A rotates at 4 -> (4, 1); B, still on
the old key, upgrades -> (5, 0): refused; B then rotates once at 5 -> (5, 1): NOT refused,
the version decides, A takes B's header, key and password slots, whatever the stamps. So
one rotation on the stale upgraded device gets past the refusal (at one version it needs
two rotations or a later stamp). Same family as "the epoch is a count, not revocation";
the refusal compares the counts strictly. Pinned in the rotation test (`level`). A
stricter rule (refuse unless the newer version has the strictly greater epoch, or equal
epochs and the same key) would be a new rule: not built.

**Not covered at 5** (same code as at 4, tested there in `tests/attachment_swap.rs`): the
icon repoint of `replace_attachment_refs`, `ResealRefused`, the salt and argument
refusals of the rotations, a new password WITH the re-seal entry point, the slot cap.

**Sites that need real handling of `StaleKeyEpoch` (packages 5/6; nothing built):**
vault-sync `synced/reconcile.rs` `merge_in` (both merges, ~:544 and :553: today
`emit_error`, repeated on every external change), `merge_conflict` (:918: the conflict
copy stays forever), `adopt_reverified` (:1269: the session keeps the old vault, the
DEADLOCK of checklist group 4), `synced.rs` `adopt_password_filtered` (:730, `?`), and
the three "does it cover" probes that read a refusal as "not covered" (`synced.rs:874`,
`backup.rs:832`, `reconcile.rs:992`: check that "not covered" is the safe answer there).
vault-app `state.rs` `error_message` (~:2630, falls to `sync::error_text`) and
`state/sync.rs:814` `SyncEvent::Error`; vault-cli prints the Display text. Line numbers
as of 576820d.

**Checks:** fmt; clippy; non-UI workspace 1,587 / 18 skipped; vault-core with `sync` 899 /
16 skipped; vault-app tests compile; ledger 560/560; `cargo check` in `fuzz/`. No
mutation testing, no fuzz run (no decoder or merge rule changed), no 3,000-case soak.

## PACKAGE 4, SLICE 2 AS BUILT (2026-12-19, on slice 1, uncommitted): about +285/-16, six files + one new

`FORMAT_VERSION` is still 4; the public parser still refuses 5. No importer parsing code
was touched (no fuzz owed), no struct grew (`Item` 480, `Field` 216, `HistoryEntry` 72).

**A. Items from outside: nothing was wrong, nothing in production changed.** The
importers (`import_csv`, `import_1pux`; there is no other importer in the tree) build plain
`Item`s with `Item::new` / `Field::new` / a `HistoryEntry` with `rev: None` and
`field_id: None`, and know no vault. The ONLY way such an item enters a vault is
`insert` / `try_insert` (measured first by `serialized_len_with`), so at 5 `settle_write`
with `before = None` gives every field a random `rev` and an empty `prior` and every
entry a random id; nothing is derived (`Rev::for_*` is for data that was in a pre-5 file).
Importers always make new item ids (`Item::new`), so a second import of the same file
adds the items again at 5 as at 4 and never meets the "already in the vault" refusal;
handing the SAME `Item`s in twice replaces at 4 and is refused at 5, by the measurement
too (so the app's import says "Import failed" before it inserts anything). `export_csv`
reads values only: its bytes at 5 are its bytes at 4 for the same content.
Tests, `vault/import5_tests.rs` (two; helpers `pux()` builds a zip with the `zip` and
`serde_json` dependencies the crate already has, `imported`, `revs`, `distinct`, `held`):
`an_import_at_5_gets_every_id_from_the_insert_and_a_second_one_adds_as_at_4`,
`an_export_holds_no_id_and_its_import_or_a_copy_of_an_item_starts_new_lineages` (the
second also pins the app's two copy paths: a clone of a stored item under a new id keeps
values and entries under ids it does not share with its source, and leaves the source's
markers and legacy stamps behind).
LESSON: 1PUX `passwordHistory.time` is unix SECONDS (x1000 in `model.rs`); a time past
`now` is rewritten to `now`, `now - 1`, .. so use small times in a test.

**CSV cutoff, measured (not guessed):** the cutoff is the importer's in-memory budget and
does not know the vault's version. Rows `a,b,c,,,` (title + two one-byte fields): 57,456
accepted, one more refused (the 57,220 recorded for package 1 was another row shape; "near
57,000" stands). That import serialises to 30,969,190 bytes into an empty vault at 4 and
33,382,342 at 5: exactly 21 bytes per id (`"rev"` key 4 + byte-string head 1 + 16), 42 per
row, both under half of the 64 MiB file cap, so the importer's budget still ends an
import before the file cap does. The 21 bytes per id are pinned in the first import test
(`21 * (11 + 3)`); the 57k measurement was a throw-away test (7 s in debug), not kept.

**B. The purge: reachable, tested, no caller, nothing built.** ONE public call,
`purge_tombstones_older_than`; it already drops `removed_history_ids` by `removed_at`
at 5 (W2; `write5_tests::the_purge_drops_markers_older_than_the_cutoff_by_removed_at`,
and the law generator calls it). No production code calls it at ANY version: not
vault-sync, not the CLI, not the app (`vault-app/src/state.rs:436` says so and why: the
rollback anchor counts item records, so a purge would read as a rollback). The checklist
item "no caller for the purge" therefore means "nobody calls it", not "5 is unreachable".
It stays that way until a fleet-wide rule exists (owner).

**C. `Item::is_current_value(&self, entry: &HistoryEntry) -> bool`** (public, `item.rs`):
the body of the former crate-private `lineage::is_current`, which is gone (one
implementation; `deletion_marks` calls the method). True when the entry names a live
field of the item and carries that field's `rev` AND its value. Always false below 5
(nothing has an id), and the same data stays false through the upgrade: the entry format
4 leaves when the same value is set again has a history-form id, the field a field-form
one. On `Item`, not `UnlockedVault`, because the app also shows frozen copies and backup
items. Nothing else of `Rev` was exposed: rows are keyed by `HistoryEntry::rev` itself
(`Eq` + `Hash` + `Clone`, already public). 02 has the sentence under
`purge_tombstones_older_than`.
Tests: `write5_tests::the_public_query_is_true_for_exactly_the_entries_a_deletion_refuses`
(six near misses; for every held entry the query equals "`remove_history_entry_by_rev`
refuses with `is the current value`"), `tests/history.rs::
below_format_5_every_history_entry_is_a_past_value`.
READINGS (simplest, pinned, the owner can overrule): an entry that only borrows the id
with another value is NOT current (shown, deletable); an entry with the same value under
another id is NOT current (a record of an earlier use, shown as at 4).

**Outside vault-core, for packages 5/6 (nothing built; lines as of 576820d):**
- `vault-app/src/state/edit.rs:1238` new-item Save uses the PANICKING `insert`
  (`vault.edit(|v| Ok(v.insert(item, now)))`); the id is a fresh `Item::new` id so the
  format 5 refusal is not reachable today, but `try_insert` (as `:1241` already does)
  would make it an error message instead of a crash. One line.
- `vault-cli/src/main.rs:1587` (`vault import`) and `:1363` (`vault add`) also use the
  panicking `insert`; fresh ids, same remark.
- `vault-app/src/state/transfer.rs:581` (import) and `state/viewer.rs:158` (copy to
  current vault) are behind `import_over_cap` = `serialized_len_with`, which returns the
  refusal first: fine as they are. `state/deleted_edit.rs:60` `as_new_item` carries the
  fields' old `rev` / `prior` into the new item; the insert drops them (pinned).
- History list (package 6): hide entries with `item.is_current_value(h)`, key rows by
  `h.rev`, delete through `remove_history_entry_by_rev` (`state/edit.rs:723` today
  deletes by stamp; `screens/main/detail.rs:1537` selects by `(replaced_at, field_id)`).
- At the bump every test OUTSIDE the crate that replaces by `insert` on a fresh vault
  breaks (`create` then makes a vault at 5): checklist group 7; 02 line 167 still says
  `try_insert` REPLACES (true at 4) and the ledger may hold a check for it.
- A purge caller would have to change `state.rs:436` (`is_newer_than` item count).

**Checks:** fmt; clippy; non-UI workspace 1,591 / 18 skipped; vault-core with `sync` 903 /
16 skipped; vault-app tests compile; ledger 560/560. In-crate tests 194 (was 191). No
mutation testing, no fuzz, no soak; `cargo check` in `fuzz/` not rerun (no signature a
fuzz target uses changed).

## PACKAGE 4, SLICE 3 AS BUILT (2026-12-19, on slice 2, uncommitted): about +290/-13, tests, fixtures and fuzz only

`FORMAT_VERSION` still 4; no production rule touched (item.rs and format5_tests changes are
in `#[cfg(test)]` modules).

**A. `v4-empty.vault`** (created at 4 by `new_vault()`, nothing inserted, empty manifest,
stamped header, epoch 0). `tests/fixtures.rs`: `regenerate_v4_empty_fixture` (ignored),
`v4_empty_opens_with_no_items_and_a_save_keeps_version_4` (also a first insert at 4); the
walk now expects >= 17 and lists it as post-removal/stamped. New
`v4_regenerators_are_historical()` guard, called by all four v4 regenerators (no-op at 4;
panics once `FORMAT_VERSION` moves). In-crate: added to `format5_tests::FIXTURES` (now 10,
so the upgrade test and `merge_from5_tests::every_older_vault_takes_..` cover it) and
`the_empty_format_4_fixture_upgrades_to_an_empty_5_and_takes_a_first_insert`.
GAPS (listed, not built): no committed pre-5 FILE holds a history entry WITHOUT
`field_id`, a legacy `removed_history` stamp, a stripped shell, or attachment tombstones
(only the in-memory `rich()` does); `v2-basic` (history with `field_id`,
`removed_fields`), `v1-empty`, `v1-forward`, `v1-icon`, `v1-stamped`, `v2-field-icon`,
`v3-basic` open in the walk but are not in the in-crate upgrade set `FIXTURES`.

**B. Outside vector.** `tests/fixtures/derived_ids.py` (stdlib `uuid.uuid5`, bytes name,
written from design §6 text). Pinned in `item::tests::derived_ids_match_the_python_script_vectors`
(7 vectors: field form, history form under field id and under item id, empty value in both
forms, a 2/3/4-byte UTF-8 value in both forms). Rust and Python AGREE on all seven.

**C. Fuzz.** No public path reaches `five::merge_items` while `FORMAT_VERSION` is 4
(`parse` refuses 5, `upgrade_format` goes to 4, `merge_from`/`merged_item` dispatch on the
vaults' versions). `merge_pair` extended, not a new target: the high bit of each device
byte opens that side from `upgraded_base()` (password unlock + `upgrade_format` once per
process, saved); snapshots use `encode_item_plain_for(vault version, ..)`; op 8 deletes by
`remove_history_entry_by_rev` when the entry has a `rev` and `a2 >= 0x80`; `laws_at_5`
(skipped below 5): `a <- b` equals `b <- a` on copies, and re-merging either input changes
at most once. Seeds `seeds/merge_pair/v5-*.bin` (8). Run now (format 4 only): 17,457 runs
in 121 s, no crash. THE BUMP SLICE: nothing to flip in the target; rerun `seed.sh` and
`merge_pair` (and `vault_parse`, `inner_payload`), confirm with a one-off print or a
temporary assert that a `v5-*` seed opens a side at 5; add v5 fixtures (the walk demands a
`v5-` file); the v4 regenerators then refuse to run.

## PACKAGE 4, SLICE 4 AS BUILT (2026-12-19, on slices 1-3, uncommitted): THE BUMP, `FORMAT_VERSION` = 5

Sizes (no snapshot of the tree before the slice existed, so part (a) is the tracked diff
minus the recorded sizes of slices 1-3; (b) to (d) are measured between snapshots):
(a) constant, parser, creation, scaffolding, vault-core green: about +990/-380, 45 files
(src about +233/-83, tests about +758/-296); (b) fixtures: +777/-5 and three files
(6,562 bytes); (c) other crates, ledger, specs: +307/-116 (vault-sync +24/-20, vault-app
+123/-31, ledger +143/-51, specs +6/-4, late core +11/-10); (d) fuzz: +21/-10.

**The upgrade trigger (design §6, nothing left open).** `upgrade_format` moves a vault to
`FORMAT_VERSION`, now 5, exactly as it moved vaults to 3 and 4: an explicit call (the app on
the next PASSWORD unlock, `vault upgrade` in the CLI, both through their existing
`version < FORMAT_VERSION` condition, so no line outside vault-core changed). No unlock of
any kind upgrades, read-only or not; a plain save keeps the version; a vault at 4 keeps
the format 4 rules until that call or a merge with a copy at 5 (adoption, `merge_from_5`).
A rotation of a vault BELOW 4 lands on 5 (`stage_rotation`: `FORMAT_VERSION` below
`KEY_EPOCH_VERSION`); a vault at 4 or 5 keeps its version through a rotation. A build
from before the bump sees `UnsupportedVersion(5)` ("unsupported vault format version 5"):
CONFIRMED by running the committed tree 576820d against the three v5 fixtures.

**Scaffolding.** GONE: `VaultFile::parse_up_to` (inlined into `parse`), every "under
construction" doc. KEPT, each for a stated reason:
- `VALUE_ID_VERSION` (= 5): the gate between the format 4 rules and the format 5 rules;
  equal to `FORMAT_VERSION` today, a later bump moves only the latter.
- private `upgrade_format_to(target, ..)`: production passes `FORMAT_VERSION` only. In-crate
  tests pass 4 to get "the vault an older build's upgrade left": the ONLY way this build
  can put a version 3 copy beside a version 4 copy of one vault, a pair the frozen merge
  still handles (`vault::tests::the_guards_behind_..` now loops `[4, FORMAT_VERSION]`;
  `format5_tests::a_version_3_copy_merging_one_upgraded_to_4_becomes_4_by_the_format_4_rules`).
  OWNER DECISION to confirm (alternative: delete it and lose that coverage).
- `format_4_rules_only` (restore guard, backup at 5 into a vault below 5): untouched.
- The frozen merge in `merge.rs`: code untouched; ONE doc sentence removed ("No build can
  meet it while `FORMAT_VERSION` is 4").

**Where a test gets a vault at 4 now (reuse, do not rebuild):**
- integration tests: `common::v4_vault()` = the committed `v4-empty.vault` unlocked as
  `device()` (same password, KDF, `created_at`, header stamp as `new_vault()` had). Every
  such vault shares one `vault_id` and key.
- in-crate: `format5_tests::create_four(device)` = `create` at 5, then the version set to 4
  and the password slot wrapped again under the AAD of 4 (fresh nonce); empty, so nothing
  else differs. Random vault id, stamp 1, as `create` gave.
- ledger: `spec_checks::v4_vault(device)` (fixture); `hunt_core_1207::new_vault_at_4`
  changes its password (keeps the version). App: `synced_at_4(dir)` in three test modules
  (fixture as the package file, `SyncedVault::unlock`, which never upgrades).
- `common::assert_item_eq` / `assert_vaults_eq` NOW COMPARE `rev`, `prior`, entry ids and
  id markers (`assert!`, nothing printed). Across an upgrade use
  `assert_vault_content_eq` / `assert_item_content_eq` (no ids, history in one fixed order).
- `common::reseal_item` and `rotated_by_an_older_build` seal with the FILE'S version.

**Retarget rule applied (report it as the reading taken):** a test that pins a rule which
is format 4's own keeps its assertions and moves to a vault at 4 (the rule is frozen and
still what such a vault does); a test of anything else runs at 5 and was changed only
where format 5 says otherwise. Consequence to know: `merge.rs`, `merge_hunt.rs`,
`header_merge.rs`, `attr_stamps.rs`, `card_rule.rs` and friends now exercise the FORMAT 5
merge; the frozen merge keeps `merge_props.rs` (every law, now on `v4_vault()`; laws 6 and
7 also at 5), `history_ancestor.rs` (36), `history.rs`, four tests of `merge.rs`, eight of
`restore.rs`, the in-crate oracle, and the ledger's hc7 family / m03 tie / m05 / fo04.
Format 5 facts the retargets pinned:
- a field tie at one stamp falls to the greater `rev`, which is RANDOM for values written
  at 5: a test that expects a tie winner by device id fails about every second run (found
  in the ledger: `m03` passed once and failed once). Never pin a tie winner at 5.
- history entries of one stamp are ordered by `rev`: sort before comparing.
- a conflict loser is recorded at the WINNER's stamp; two different records at one stamp
  restamp `max + 1` on BOTH sides (record-level keys included); two tombstones keep the
  later `deleted_at` and so restamp (`recently_deleted` strip test: 3,001 at 5, 3,000 at 4).
- an older write of the value that was replaced (an icon-only edit) raises the stamp in
  `prior`, so the merged record differs once from both inputs (`field_icon` merge test).
- `insert` at 5 takes no legacy `removed_history` stamp from the caller and clamps history
  stamps to the item's: test data with entries "ahead of the item" is format 4 data.
- a field with a value costs 21 bytes more sealed; the smallest live item WITH a field is
  274 bytes sealed at 5, so the 255/256 ciphertext head is crossed with a field-less item.
- a value write lengthens the file by one `prior` pair (ledger `v01`: the same-size write
  is the title now).

**FINDING, law 16 (not caused by the bump: the seed fails on 576820d too).** Seed
`cc 67de566dffa9b2bab4f6f593f41ce2a7f42be0dfa990c5427ddb27b2031590a9` (count 4). Shape: D1
sets a password value; D2 takes it, turns the field into TEXT, then loses to D0's later
value: the copy is dropped as text, recorded nowhere (§8 "losing a conflict as text"), and
its id enters `prior` as beaten. D1's own password-kind copy is then an ANCESTOR to
everything descending from D2 and a concurrent LOSER to D0 alone, so the value is recorded
only in the two of six orders where D0 and D1 meet first. By the rules as approved; §8
does not state it for merge orders. Built: pin
`history_laws5_tests::a_value_beaten_as_text_on_one_device_lets_the_merge_order_decide_its_record`
and ONE narrow exemption in `recorded` (`unrecorded`: a value in use on one input whose id
is in another input's `prior` for that field while that input holds no record of the value
in the group). Checked: without the filter the pin and the seed both fail; 2,000 cases
pass with it. OWNER: confirm the exemption and the §8 sentence, or change the rule (e.g.
no `prior` entry for a copy dropped as text). The auto-written
`crates/vault-core/proptest-regressions/` was removed, as before.

**Fixtures (regenerators `regenerate_v5_*`, guard `v5_regenerators_are_historical`).**
- `v5-basic` (2,056 bytes): created at 5; login whose password changed once (`prior` of
  one pair, entry under the replaced value's id), note with one attachment reference and
  one `removed_attachments` marker. Random ids only.
- `v5-history` (3,093): `v4-empty` filled at 4, upgraded at `T0 + 220`, written at 5.
  Derived ids (field form and history form, one under the ITEM id for an entry without
  `field_id`), a random id whose `prior` names a derived one, two `removed_history_ids`
  (entry id + field form), legacy stamp `T0 + 211`, trashed item, stripped shell, an item
  inserted at 5 with a carried record. Shares `vault_id` and key with `v4-empty`.
- `v5-meta` (1,413): the eight unknown-key sites of `v4-meta` at 5; the field of unknown
  kind rewritten once (unknown keys beside `rev` and `prior`).
- Tests: three in `tests/fixtures.rs` (content, a save keeps everything at 5 with ids, a
  further deletion); the walk expects >= 20 files and checks "ids iff version 5";
  in-crate `the_committed_v5_fixtures_hold_the_ids_their_history_gives_them` (which ids).
- `format5_tests::FIXTURES` holds ALL 17 pre-5 files; every one upgrades. No finding.
- Also added as inputs: `rotate_with_password` (v5-basic, v5-history keep 5),
  `v4_binding::v4_files` (v5-history, v5-meta), `duplicate_ids`, fuzz `vault_unlock_key`
  (third base `v5-history`, items compared as payloads of the vault's version).

**Outside vault-core: tests only, no production line.** vault-sync 4 files (version
literals; relabel 5 -> 4; `restore_restamp::rename` through `update`). vault-app 17 tests:
5 simple (constants, relabel, `removed_history_ids` after a history deletion in the
editor, the backup viewer reading the entry's stamp); 12 history-list tests moved to a
vault at 4 (`synced_at_4`), because the list is keyed by stamp, field and rank and the
tests stage swaps and shifts among equal stamps, which only format 4 has. NO TEST IGNORED.
Ledger 36 checks: version literals with a dated comment, the format 4 rule checks on
`v4_vault`, `sv01` writes `rev`, `v01` same-size write is the title. Specs: 01 §1 range,
§9 one "Version 5" paragraph and the rotation target; 02 `upgrade_format`, the two
"not released" notes, `try_insert` at line 168.

**Fuzz.** One-off assert (removed): `v5-setfield-tie` opens (5, 5), `v5-a-only-setfield-tie`
(5, 4), `setfield-tie` (4, 4). After `seed.sh` (copies the v5 fixtures into
`seeds/vault_parse`): merge_pair 13,675 runs / 121 s, vault_parse 746,836, inner_payload
78,400, vault_unlock_key 186,302; no crash.

**Checks.** build; fmt (workspace, ledger, fuzz); clippy; non-UI workspace 1,603 / 22
skipped; vault-core with `sync` 915 / 20 skipped (six more runs green); vault-app 1,110 /
2 ignored (twice; the intermittent passphrase test passed); vault-macos all binaries
green; ledger 560/560 (five runs); `cargo check` in fuzz; in-crate 199 at 1,000 cases.
`target/debug/deps` was at 111,777 files: `cargo clean --profile dev` done.

## STATE OF THE TREE AFTER THE BUMP (2026-12-19; start here for packages 5 and 6)

- `FORMAT_VERSION` = 5 = `VALUE_ID_VERSION`. `create` makes vaults at 5, `parse` reads 1
  to 5, `upgrade_format` goes to 5 (derived ids, nothing restamped, non-password slots
  dropped). Everything of the pre-bump checklist group 2 is done except: `merged_item`
  still answers for a pair `merge_from` refuses; public `merge::merge_items` / `item_eq`
  take no version (the app's history tests still call `merge_items`, on vaults at 4).
- NOT BUILT, by scope: every production line of vault-sync, vault-cli, vault-app.
  `StaleKeyEpoch` in the reconcile paths (group 4 of the checklist, the deadlock
  included), `try_insert` for the three panicking `insert` callers, the history list keyed
  by `rev` with `is_current_value` hidden and deletion through
  `remove_history_entry_by_rev`, Touch ID re-enrolment after an adoption by merge, the
  release note. The app DOES upgrade a version 4 vault on the next password unlock already
  (its condition reads the constant; test `password_unlock_upgrades_v1_to_v4_..`), so from
  the first password unlock with this build a real vault is at 5 and an older build on
  another Mac shows "created by a newer version". THAT MAKES PACKAGES 5 AND 6 A
  PRECONDITION OF SHIPPING THIS BUILD, not a follow-up.
- Text owed: design §4 cap, §6 rule 1, the §8 sentences (now also the text-kind order
  limit above); 03 §5 and 05 for format 5; 01 §4 shapes and §7 `StaleKeyEpoch`; README
  release note; traceability.
- Open with the owner: `upgrade_format_to` kept for tests; the law 16 exemption; the
  retarget rule (format 4 rule tests on vaults at 4); and the earlier list (two-tombstone
  restamp, tombstone between live copies, restore decisions, equal-epoch limit).
- Not run in this slice: mutation testing, the 3,000-case soak, the bug hunt, fuzz targets
  other than the four named, `cargo deny` / `cargo audit` (no dependency changed).

## FIX BATCH AFTER THE PACKAGE 4 REVIEW (2026-12-19, `f5-p4fix`): tests, fuzz, one spec line; NO production line

- W4 seeds: the in-crate laws use proptest's default persistence and the auto-written
  `crates/vault-core/proptest-regressions/` is removed by convention, so the seeds were
  replayed through a temporary file there (both reproduced) and NOT kept; the pins stand in.
  Law 15 (`c93e54ba..`): pin `a_live_copy_between_two_deletions_lets_the_merge_order_decide_whether_it_lives`
  (live only in orders 0-2-1 and 2-0-1: the D0+D2 merge is restamped to 10,010, past D1's
  `deleted_at` 10,006; same with the upgrade before or after the walk). Exemption `lifted`
  in `whole_item_order`: one live stamp L, a tombstone with `deleted_at < L` whose
  `modified_at` >= another tombstone's `deleted_at >= L`. Law 7 (`1cf4b1fb..`): pin
  `a_purged_tombstone_comes_back_whole_from_an_earlier_file_with_a_deleted_record` (with
  the deletion after the tombstone, 10,004, the record stays deleted). Exemption: only in
  the final replay, `returned` gets `purged(item)` = the file holds the item as a tombstone,
  `fleet.since(d, file, Purged, item)`, and the probe holds a tombstone. 20,000 cases
  green (760 s, dev profile), no further seed.
- N1: `format5_tests::ids_planted_in_items_below_5_are_forgotten_by_the_upgrade`,
  `.._by_an_adoption_by_merge`, `the_rev_keyed_delete_below_5_refuses_an_entry_with_a_planted_id`
  (helper `planted_at_4`). Mutation-checked in a scratch copy: M06 (`vault.rs:2020`) killed
  by both planted tests, M33 (`below_5 ||`, `vault.rs:1346`) killed by the delete test.
- N3: twins at 4 by shared bodies: `header_merge::at_version_4_a_remote_rotation_beats_..`,
  `rotate_with_password::at_version_4_a_pre_rotation_header_with_a_later_stamp_loses_..`
  (`v4_vault()`; assertions as at 576820d plus the version kept).
- N4: two history-form vectors (`replaced_at` 0, `0x0102030405060708`); Python and Rust
  agree. N5: `laws_at_5` asserts no change on the FIRST repeat merge; 120 s, 12,961 runs,
  no crash, so no restamp tolerance was needed. N6: one line in 01 §7.
- Left: `error.rs` module doc still says `StaleKeyEpoch` is "not in that listing yet"
  (production doc, not touched); §8 sentences for both W4 limits still owed.

## W2 FIX: EQUAL EPOCHS, TWO VERSIONS, TWO KEYS ARE REFUSED (2026-12-21, on 813226c, uncommitted at the time of writing)

Owner decision 2026-12-21 (security review W2; the "Pinned, for the owner" paragraph of
package 4 slice 1 is hereby CLOSED). `merge_from_5` returns `VaultError::StaleKeyEpoch`,
before anything but the vault-id check, when the versions differ AND
(the newer version has the lesser `key_epoch` [rule of 2026-12-18, unchanged] OR
the epochs are equal and `*self.keys.local_state_tag != *other.keys.local_state_tag`).

- **What is compared: the in-memory `Keys.local_state_tag` of the two unlocked vaults,
  not a header field.** Same vault id (checked first) = same HKDF salt, so equal tags =
  equal vault keys; public by design, plain `==` as in `restore.rs` and
  `password_slots_verified_by`. No header field can tell "same key": slots are the key
  under a KEK and a random nonce; upgrade, `change_password`, enclave enrolment all
  rewrite slots / ids / salt / stamp over ONE key. The key is also exactly what an
  adoption replaces. Do not replace this by any slot-set or stamp comparison.
- **Must still merge (pinned):** never rotated 4 vs 5; password changed without rotation
  on either side; enclave slot added on either side; one rotation both have seen, then
  one upgrades. Same key => the version decides as before (so a password changed at 4
  without a rotation is STILL dropped for the upgraded twin's header; not part of W2).
- **Same version is never refused** (4/4 is the frozen merge and never reaches
  `merge_from_5`; 5/5 skips the block): later stamp wins at equal epochs.
- **How it clears:** the vault at the LOWER version runs `upgrade_format` with its own
  password; the header stamp becomes `max(now, stamp + 1)`; then the ordinary tuple
  decides. Consequence to keep in mind (accepted with the decision, PROGRESS W2 line):
  with a real clock the upgrading side's fresh stamp is the latest, so the side that was
  at the lower version wins even when its rotation was the EARLIER one. The epoch is
  still a count, not an order of events. (SUPERSEDED the same day: an upgrade now
  stamps `stamp + 1`, so the later CHANGE wins; see the upgrade stamp rule at the end.)
- **Also refused now, not named in the brief:** an UNCOUNTED rotation by a build from
  before format 4 (`common::rotated_by_an_older_build`: (3, 0, new key)) against a
  pre-rotation copy upgraded to 5 ((5, 0, old key)). Before, the version brought the old
  key back unconditionally; now refused, and after the rotated side upgrades the
  rotation's stamp + 1 beats the bare upgrade (upgrade stamp rule at the end). Same for epochs saturated at
  `u64::MAX` (not tested). Pairs below 5 on both sides (3 vs 4) stay on the frozen path.
- **Display text changed** (pinned in `the_upgrade_of_a_device_on_the_old_key_..`):
  "merge refused: the vault at the newer format version does not hold the key the other
  vault rotated to; upgrade the vault at the older format version first". The remedy is
  the same in both cases: the vault at the OLDER version upgrades.
- **Tests:** `merge_from5_tests`: `a_rotation_at_5_cannot_undo_a_later_password_change_made_at_4`
  (scenario, both directions, nothing changed, clearing, both merge orders, one header,
  only the new password opens), `at_one_version_two_keys_at_equal_epochs_still_fall_to_the_later_stamp`
  (4/4 and 5/5), `two_versions_on_one_key_merge_whatever_became_of_their_slot_sets` (six
  cases); module helpers `refused`, `opens`, `open_with`, `change_and_rotate`.
  `mutators5_tests` rotation test: the `level` pin now asserts the refusal after ONE
  rotation at 4. `tests/rotate_with_password.rs`:
  `an_uncounted_rotation_below_4_meets_a_stale_copy_upgraded_to_5_only_after_its_own_upgrade`.
- **Not affected, checked:** `fleet5` (no rotation step), `merge_props` law 7 (fleet at
  one version), model5 (items only), fuzz `merge_pair` (one key throughout).
- **Spec lines:** 02 (under `merge_from`; also its stale "01 §7 does not carry the
  variant yet" clause), 01 §7 listing. 03 §5 text for format 5 is still owed and must
  carry both refusals. vault-sync / app handling of `StaleKeyEpoch` (package 4 slice 1
  site list) now has a second way in: a conflict copy or on-disk file from a device
  that rotated separately; the remedy there is to upgrade OUR vault when ours is the
  lower version, or to wait for the peer when it is.

## UPGRADE STAMP RULE: `upgrade_format` STAMPS `slots_modified_at + 1`, NEVER THE CLOCK (2026-12-21, on 7dcccc6, uncommitted at the time of writing)

Owner decision 2026-12-21 (review W-a of package 5, PROGRESS "Log — Format 5 package 6").
Supersedes the "consequence to keep in mind" of the W2 entry above (the side that upgrades
last no longer wins).

- **Rule as built:** `upgrade_format_to` ends on `bump_slots_stamp(0)`, i.e.
  `stamp(0, header.slots_stamp())` = old stamp + 1 (saturating), device id = this device.
  Public `upgrade_format(password, _now)` keeps its signature; `now` is UNUSED (no item
  stamp is written by an upgrade either). Private `upgrade_format_to(target, password)`
  lost the parameter (two in-crate callers). A rotation that is also the upgrade
  (`commit_rotation`, vault below 4) is a real change and still stamps `max(now, s + 1)`.
- **Never-stamped header gets 1, not `now`** (stricter reading; the brief allowed `now`
  "if the only sensible value"). Only a v1 file from before v1.1 that no stamping build
  saved is unstamped; it holds no slot change, and with `now` its late upgrade would
  outrank a twin that upgraded earlier and changed its password since (pinned). Same
  value as `header_for_write` (first save = 1); a file saved once then upgraded = 2.
- **Two upgrades of one file tie on the stamp**; the header tuple `(version, key_epoch,
  stamp, slots_device_id, canonical slot bytes)` falls to the device id (greater wins on
  both sides), for one device id used twice to the slot bytes (nonces differ). One merge
  each way, then silence. Before the rule the later clock decided; both deterministic.
- **Why it is sound:** a device with at least one real slot change plus its upgrade is
  at `s + 2` or later, a bare upgrade at `s + 1`; between two real changes the upgrade
  adds one to each. Residual stated in the doc comment: two changes 1 ms apart, the
  earlier before its device's upgrade and the later after, tie and fall to the device id.
- **Consequence not in the brief:** the documented residual of 01 §9 (a rotation by a
  pre-format-4 build, epoch 0, lost to a stale copy merely UPGRADED later) is CLOSED for
  the bare upgrade; it remains only for a stale copy that makes a real slot change after
  the rotation (last writer at equal epochs). 01 §9 sentence reworded; the test is now
  `a_rotation_by_an_older_build_at_version_3_beats_a_stale_copy_upgraded_later`
  (`tests/rotate_with_password.rs`, `stale(enrolls)` pins both halves and the remedy).
- **Tests added** (`merge_from5_tests`, const `WALL`, helper `fixture(name)`):
  `an_upgrade_stamps_one_past_the_header_stamp_whatever_the_clock` (rich at 4, unstamped
  v1-empty, the same saved once; `now` in 0, stamp, wall, u64::MAX),
  `two_upgrades_of_one_file_at_different_clocks_end_on_one_header` (stamped and
  unstamped; device ids A/B, B/A, A/A), `an_upgrade_at_the_wall_clock_leaves_the_later_of_two_rotations_the_winner`
  (both orders, both merge directions, loser carries the greater device id),
  `the_upgrade_of_a_never_stamped_file_loses_to_a_real_change_made_before_it`.
  `upgrade_laws5_tests`: law 9 header equality now also across clocks; law 10 pins equal
  stamps and "one header both ways" (the second fleet device, greater id, wins).
- **Existing tests that changed (all asserted the clock as the stamp):** `v3_binding` (3
  asserts), `v4_binding` (enrolment stamp + 1), `merge_hunt` (unstamped: 1),
  `planted_slots` header size 338 -> 330 for `upgrade_format` (stamp 1 is a one-byte
  integer), `rotate_with_password` (the residual test above; in
  `a_rotation_below_version_4_upgrades_and_beats_..` B now enrolls Touch ID to get the
  later stamp the epoch must beat). `fixtures.rs`: `v5-history.vault` keeps its old
  clock stamp `V5H_AT + 10` (frozen file, regenerator historical; comment only).
- **Do not "fix" by threading `now` back in.** A test that needs a later header stamp
  on an upgraded vault makes a real slot change (`add_enclave_slot`), not a late upgrade.
- **Outside vault-core, left alone:** vault-sync's two `upgrade_format(password, 0)`
  calls (`synced/reconcile.rs` `merge_across_versions`, `synced.rs` C1 path) are now
  redundant and harmless; the app (`vault-app/src/state.rs`) and CLI (`vault-cli/src/main.rs`)
  still pass the wall clock, which is ignored. Ledger test
  `qa/spec-checks/tests/v4_format_1130.rs::v4n_residual_older_build_rotation_at_v3` pins
  the closed residual and FAILS by design until the ledger's owner turns it round
  (not edited: the ledger is independent of implementers). Spec lines: 02
  (`upgrade_format`), 01 §9 (residual), 03 §5 "Upgrade stamp".
