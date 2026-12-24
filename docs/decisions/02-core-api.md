# Decisions — 02 `vault-core` public API

History taken out of `specs/02-core-api.md`. Format and rules: `README.md` in this folder.

## Opening paragraphs

- **2026-11-19** · spec aligned to code · The one exception to "no globals" was written down: `generator.rs` keeps the parsed EFF wordlist in a `static` `OnceLock` cache.
- **2026-11-29** · owner decision · The optional `keepass` dependency and the `kdbx` feature were removed with KeePass import (see "`import` / `export`").
- **2026-12-04** · owner decision 2026-12-04 · `hmac` became a direct dependency, for `local_state_mac` (01 §3). It was already in the tree through `hkdf`.

## Module layout

- **2026-12-23** · spec aligned to code · The listing omitted the public modules `attachment` and `kdf` and showed `merge` at the top level. In `crates/vault-core/src/lib.rs` the merge is `vault::merge`, re-exported as `vault_core::merge`. The listing now has the three as the code has them.

## Core types

- **2026-10-30** · Item categories were removed: `Item` has no `kind`, and templates add a tag (#login, #note, #card, #identity) instead.
- **2026-10-31** · The per-attribute stamps of `Item` (`title_modified_at`, `favorite_modified_at`, `tags_modified_at`, `icon_modified_at`; 01 §4) were added.
- **2026-10-31** · `Field` got a stable identity, `id`.
- **2026-11-07** · `Field.icon` was added, an app-interpreted symbol name.
- **2026-11-15** · owner decision · `FieldKind` gained `Pin`; `FieldKind::ALL` has 10 entries with it.
- **2026-11-16** · A field icon may be any identifier of the bundled Lucide catalog.
- **2026-12-23** · spec aligned to code · The comment on `Field.kind_raw` read "as on Item", but `Item` has no `kind_raw`. It now says what `crates/vault-core/src/item.rs` has: the on-disk `kind` string of an `Other` field, written back verbatim (`"other"` if absent), ignored for known kinds.

## `LockedVault`

- **2026-11-19** · spec aligned to code · Argon2 runs once per unlock: the KEK is derived once and tried against every `password` slot.
- **2026-11-21** · bug hunt 2026-11-21 L1 · Guarantee 4 holds on the `unlock_with_key` path as well.

## `UnlockedVault`

- **2026-10-31** · `set_field` addresses the field by its id.
- **2026-11-03** · Recently Deleted: `delete` keeps the whole item under its tombstone, and stripping a tombstone became a separate step. A stripped tombstone is what every tombstone was before this date; the format was unchanged and `FORMAT_VERSION` did not change. `purge_tombstones_older_than` was left unchanged, still unused by the app. Known residual from the change: tombstones written before 2026-11-03 count as trashed until the first sweep.
- **2026-11-06** · bug hunt L1 (2026-11-06) · Trash membership was defined through `Item::is_trashed()`, and a strip and a recover restamp strictly past `max(modified_at, deleted_at)`.
- **2026-11-15** · owner decision · `set_field` pushes history for `pin`-kind fields too: PINs keep the history disclosure.
- **2026-11-19** · spec aligned to code · Every mutation stamps `max(now, previous + 1)` and `device_id = self.device_id`; the `update` stamp formula, with `recover` and a strip floored past `deleted_at`, was written as the code has it.
- **2026-11-19** · spec aligned to code · `add_passkey_slot` was marked as not implemented and not in the code as of that day.
- **2026-11-26** · The 03 §5 bump became symmetric, which the equal-stamp residual of Recently Deleted relies on.
- **2026-11-27** · security review 2026-11-26 L-02 · `serialize` writes a never-stamped header stamped with 1 (01 §2). The spec gave no date; the words entered it with commit `4de3f4c` of 2026-11-27.
- **2026-11-29** · security review 2026-11-28 L-29 · `change_password_and_rotate` is one atomic step (01 §3). The spec gave no date; the line entered it with commit `03051f2` of 2026-11-29.
- **2026-11-30** · `try_add_enclave_slot` returns `Malformed` at 256 slots and leaves the vault unchanged.
- **2026-11-30** · owner decision 2026-11-30; security review 2026-11-28 L-39 · `local_state_tag` (01 §3). This spec gave no date; the date is the one 01 §3 recorded for the decision (the line entered this spec with commit `58195c6`, dated 2026-11-29).
- **2026-12-02** · `restore_content_from` (03 §4) was added, with typed refusals: `VaultError::RestoreRefused(RestoreRefusal { OtherVault, OtherKey, StampExhausted })`.
- **2026-12-04** · owner decision 2026-12-04 · `local_state_mac` (01 §3) was added.
- **2026-12-04** · security review 2026-12-04 I-35 · `replace_attachment_refs_and_rotate` makes the swap and the rotation one all-or-nothing step, and `swaps` must be exactly `attachment_refs()`.
- **2026-12-06** · `serialized_len` was added.
- **2026-12-06** · security scan 2026-12-05 finding 13 · `serialized_len_with` was added (commit `4a9120f` of 2026-12-06; the spec gave no date). It serves callers that must refuse an insert that would pass a size cap before making it (the app's import check).
- **2026-12-07** · spec aligned to code · 01 §7's error list carries `RestoreRefused` and `ResealRefused`. This spec had said the amendment was pending.
- **2026-12-11** · security review 2026-12-11 L-63 · In a restore, "newest stamp of that item" and the `StampExhausted` refusal count the item, attribute, field, field-marker and attachment stamps only, and `RestoreReport.stamp` is the greatest stamp the restore wrote (03 §4).
- **2026-12-11** · security review 2026-12-11 I-42 · The `serialized_len_with` text was corrected: the length is the same for any `now` ≥ 2^32 only as long as no stamp inside the given items is below 2^32.
- **2026-12-18** · `remove_history_entry_by_rev` and `merged_item` were added, and the history and id rules of a restore were written down (design §4 "Restore", Revision 4).
- **2026-12-19** · `Item::is_current_value` was added. The same day's design rule (design §6, "rule of 2026-12-19"): for an entry written before format 5, `remove_history_entry_by_rev` marks the field-form id of its value too.
- **2026-12-21** · `insert` panics where `try_insert` errs, an id the vault already holds included; production callers use `try_insert`.

## Also exported

- **2026-11-19** · spec aligned to code · The list was verified against `lib.rs` and the modules.
- **2026-11-26** · security review 2026-11-26 L-20 · `KdfParams::below_recommended()` is advisory; `validate` does not enforce it.
- **2026-12-06** · `Item::is_card()`, `Item::is_card_number(&Field)` and `item::tag_matches(a, b)` were added to the list.
- **2026-12-07** · spec aligned to code; bug hunt N-2 · `try_insert` refuses an id the vault already holds.
- **2026-12-11** · security review 2026-12-11 M-10 · `tag_matches` first returns false when the trimmed byte lengths differ by more than a factor of 9.
- **2026-12-15** · The format 5 types `Rev` and `HistoryTombstone` were added to the list.
- **2026-12-19** · spec aligned to code · The `try_insert` text was aligned again, for format 5.
- **2026-12-23** · The codec functions of the `format` module were written into the list as the format 5 only build has them.

## `totp`

- **2026-11-27** · security review 2026-11-26 I-14 · The period is bounded to 1–300 s (`MAX_PERIOD`). An unbounded period made an effectively static code.

## `generator`

- **2026-11-17** · owner decision · `strength_bits` is the zxcvbn estimate. It replaced the naive pool×length estimate because of the strength-meter cliffs. `generated_bits` dates from the same day; the UI generator preview uses it.
- **2026-11-19** · `password` clamps `length` up to `PasswordSpec::min_length()` and falls back to lowercase when no class is enabled.
- **2026-11-19** · spec aligned to code · The clock reads of zxcvbn and of `KdfParams::calibrate` were written down as the accepted exception to the no-I/O rule.

## `search`

- **2026-10-31** · Field-name comparisons in search and export are ASCII case-insensitive.
- **2026-12-23** · security review 2026-12-23 M-14 · `SearchIndex` added: per item the folded texts the ranking reads, updated incrementally by a keyed content digest (titles and tags at the update, secret texts on first use, all zeroizing), with results equal to the one-shot `search`, which stays. It replaced folding every title, tag and note at each keystroke and list refresh (0.7 to 1.6 s per keystroke after a hostile import). The sort rule now says the folded title and the id order it falls back to, as the code always did.
- **2026-12-24** · code review of the M-14 fix · The index's limits are stated (first fold paid once on the caller's thread, queries still scan the folded text, folded copies held in memory and grown by NFKC, every item hashed per `update`, freed intermediate buffers not wiped), and the digest is named as what it is: the standard library's default hasher under a `RandomState` key, a change detector. The review of 2026-12-23 had proposed a bound on the folded length; none was added, because it would change what a search finds. Accepted for now: after a hostile import the stall is once per content and no longer per keystroke.

## `import` / `export`

- **2026-11-06** · bug hunt M2 and security review (2026-11-06) · `import_1pux` bounds `export.data` from its declared size before inflation and again while inflating; the archive as a whole is not otherwise bounded by core.
- **2026-11-19** · spec aligned to code · The CSV-injection guard was written as the code has it: `export_csv` prefixes a `'` to a cell that starts with a trigger (one more when the trigger is already behind quotes), and `import_csv` strips exactly one leading `'` before a trigger.
- **2026-11-26** · security review 2026-11-26 L-17 · Password and TOTP cells are never guarded on export or stripped on import; only title, username, url and notes are.
- **2026-11-26** · security review 2026-11-26 L-14 · `import_1pux` reads the End of Central Directory record itself and refuses an archive that declares more than 10 000 entries or a ZIP64 central directory.
- **2026-11-27** · security review L-16 · The bound on `export.data` was lowered from 64 MiB to 16 MiB. The same finding is the source of the import limits (100 000 items, the 64 MiB import budget) that fail before the vault save cap.
- **2026-11-28** · security review 2026-11-28 L-42 · Masking on import: the `otpauth://` value rule for CSV and 1PUX and the 1PUX name rules.
- **2026-11-28** · security review 2026-11-28 M-07, M-08 and its follow-up · Every charge to the import budget is made before the element or copy it pays for is created, never once per finished item. Before, section titles were not counted, and millions of tiny fields or tags cost nothing.
- **2026-11-29** · security review 2026-11-28 · `export.data` is read into typed structures that name only the keys the importer uses. Until then the whole document was parsed into a value tree costing about 99 times its bytes: 1.6 GiB at the cap.
- **2026-11-29** · owner decision · KeePass (KDBX) import was removed: the importer, the `kdbx` feature, the vendored and patched `keepass` crate and its 39 transitive crates are gone, and with them security review findings M-05, M-07 (KDBX part), L-15 and L-44. With the crate went the note on it: the dependency wipes credentials and protected fields; its transient XML and unprotected allocations are not guaranteed to be zeroized, like the existing 1PUX parser.
- **2026-11-29** · The peak heap of the worst accepted and worst rejected import was measured on a release build (CSV 128 MiB; 1PUX 95 and 96 MiB).
- **2026-12-06** · security scan 2026-12-05 finding 6 · No time read from a source file lies after the import. A huge 1PUX history time became `replaced_at = u64::MAX`, and restoring any backup that held the item was then refused as `RestoreStampExhausted` for good.
- **2026-12-07** · security scan 2026-12-05 finding 34; owner decision 2026-12-07 · The username, url and notes columns of `export_csv` never take a field whose kind is sensitive or a section. Before, a masked field named "username", "URL" or "notes" was exported in that column and came back from a re-import as plain text. The password column was left unchanged.
- **2026-12-07** · security scan 2026-12-05 finding 70 · A 1PUX login field designated `username` whose `fieldType` is `"P"` is imported as a `password`-kind field still named `username`.
- **2026-12-07** · security scan 2026-12-05 finding 32; owner decision 2026-12-07 · A value from a typed `creditCardNumber` field that the card rule would not mask is imported as a `pin`-kind field.
- **2026-12-11** · security review 2026-12-11 M-10; owner decision 2026-12-11 · An imported tag longer than 256 bytes as written in the source (`MAX_IMPORTED_TAG_LEN`) is dropped, not cut.
- **2026-12-12** · The app's editor and the CLI refuse a typed tag over the same 256 bytes (`item::MAX_TAG_LEN`, `item::tag_fits`).
- **2026-12-12** · The 1PUX `fieldType` is matched trimmed and without regard to case. Until then it had to be exactly `"P"`.
- **2026-12-19** · The two-field CSV limit was measured again: 57,456 rows of `a,b,c,,,` are accepted and one more is refused. It was near 63 000 before the format 5 members grew `Item`, `Field` and `HistoryEntry`.
- **2026-12-23** · owner decision 2026-12-23; spec aligned to code · The rule on import error text read "never includes dependency parser errors or secret values". That holds for 1PUX (fixed texts only) but not for CSV: `ImportError::Csv` carries the `csv` crate's message, which reaches the app's "Import failed" toast and the CLI's error output. The message names positions only (record, line, field, byte), so the rule now says what is guaranteed for both importers (no secret values, no file content) and keeps the stricter 1PUX half. The alternative, a fixed text for CSV, was not taken: the position helps the user find the bad row. Covered by `import_errors_never_carry_secret_text`.

## Behavioural guarantees (write tests for each)

- **2026-11-26** · security review 2026-11-26 M-01 · Guarantee 6 holds across merges: `merge_from` never saves a record under an `(id, modified_at)` pair that an earlier record with different bytes used. A `created_at` carry restamps and reports `updated`; before, it was carried silently.
- **2026-11-26** · security review 2026-11-26 L-02 · Guarantee 11 (`tests/unstamped_v5.rs`).
- **2026-11-27** · bug hunt 2026-11-27 N10 · Record-level plaintext unknown keys are part of the comparison of guarantee 6.
- **2026-11-28** · security review 2026-11-28 M-06 · The manifest entry also carries SHA-256 of the record's nonce and ciphertext, so guarantee 6 does not rest on stamps alone.
