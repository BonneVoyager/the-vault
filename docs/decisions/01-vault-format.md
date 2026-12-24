# Decisions — 01 Vault file format & cryptography

History taken out of `specs/01-vault-format.md`. Format and rules: `README.md` in this folder.

## Introduction (the lines before §1)

- **2026-10-30** · A vault became a macOS package directory `<name>.vault/` whose `vault.bin` is the vault file (03 §1).
- **2026-12-23** · spec aligned to code · The opening paragraph said backups live in `<name>.vault/backups/`. Backups are not in the package: each Mac keeps its own in a local folder (03 §1; vault-sync `SyncedVault::set_backups_dir`). The paragraph now says so.

## 1. Layout

- **2026-11-19** · spec aligned to code · The list of what parsers reject was aligned to the code: wrong magic, an unsupported `format_version`, `header_len` beyond EOF, trailing bytes after the body array, an empty body or a manifest that is not the last record (`Malformed`).
- **2026-11-28** · security review 2026-11-28 L-26 · Two map keys are the same key when their canonical encodings are equal, and such a pair is `Malformed` in every map that keeps unknown keys. The check used to compare keys as written, so two spellings of one key passed the parser and were then written as a duplicate this build's own parser rejects.
- **2026-11-29** · security review 2026-11-28 L-28 and the review of its fix, 2026-11-29 · The parse bounds were added: the allocation-free walk over the CBOR heads, `MAX_HEADER_LEN`, `MIN_RECORD_LEN`, the caps on unknown entries, `MAX_SLOTS` and the header margin. A hostile 57 MiB file that used to cost 2 to 6 s and 2 to 5 GiB at parse is refused at once. In a record only `ct` is exempt from the unknown-entry caps: a 57 MiB manifest-record `id` used to be accepted at 242 MiB.
- **2026-11-30** · bug hunt 2026-11-30 F1 · A known key of a map that appears a second time in that map is `Malformed` at that entry, before its value is read. Known keys were not counted and repeats were not noticed, so a record repeating `"t": 0` twenty million times was decoded whole, about 1.6 GB and 2.8 s for a 57 MiB file, before the duplicate check refused it.
- **2026-11-30** · The parse cost of the worst structurally valid 64 MiB files was re-measured at 1.1 to 1.4 s and about 110 MiB, correcting "about 1 s at under 100 MiB".
- **2026-12-22** · owner decision ("I want to leave just format 5, the 1-4 needs to be gone" and "App will just say previous version is not supported") · This build reads format 5 only; a file labelled 1 to 4, 0 or above 5 is refused at parse as `UnsupportedVersion(v)`. Written into the spec as the paragraph "Versions read" on 2026-12-23. Commit `bc31ec9` is the last build that reads formats 1 to 4.

## 2. Header (plaintext CBOR map)

- **2026-11-19** · spec aligned to code · Three statements were aligned to the code: the KDF acceptance range (`kdf::MAX_T_COST`, `MAX_P_COST`, `MAX_M_COST_KIB`, refused as `Malformed` before any Argon2 run, enforced at creation too); that the `passkey` slot is not yet implemented (no `Passkey` slot kind, so it parses as an opaque slot of kind `Other`); and how tampering with the KDF params and slots surfaces (`Tampered(Manifest)` on the `unlock_with_key` path, `WrongPassword` on the password path for an in-range edit, `Malformed` at parse for an out-of-range one).
- **2026-11-26** · security review 2026-11-26 L-02 · A writer that saves a header without `slots_modified_at` stamps it with 1 and its own device id on that save, so the manifest binds the header from the first save on.
- **2026-11-28** · security review 2026-11-28 I-26 · `m_cost >= 8 × p_cost` KiB joined the KDF acceptance range: it is the one combination rule of the pinned `argon2` crate that the ranges did not imply. Such a header used to pass the parser and fail only at unlock.
- **2026-11-30** · owner decision · `key_epoch` was added to the header: a count of key rotations, ranked first in the header merge.
- **2026-12-04** · security review 2026-12-04 I-35 · A rotation's swap set must name every attachment reference exactly once (`ResealRefused`).
- **2026-12-05** · spec aligned to code; bug hunt 2026-12-05 L1; owner decision · A password whose slot unwraps to a key that is not this vault's key is a tamper error (`Tampered(Item(id))`, or `Tampered(Manifest)` for a vault with no items). The spec said `WrongPassword`.
- **2026-12-21** · format 5 package 5, review W-b · When a conflicted copy opened with the master password hands the session its key, vault-sync reports `KeyChangedByConflictCopy`, so the app removes this Mac's Touch ID setup and tells the user. From then until 2026-12-22 the unlock itself took the key.
- **2026-12-22** · owner decision on review W-b · A plain unlock never changes the vault key because of a copy: it leaves the copy in place and offers it (03 §6 "Key offers"), and the key is taken only at an explicit step in which the user enters the master password for that purpose.
- **2026-12-23** · security review 2026-12-23 M-13; owner's standing instruction (the review's recommended option a) · "A key from a conflicted copy" covers the copy's content too: a plain unlock takes neither the key nor the content of a copy the session's key does not open, and such a copy is merged only at the explicit step. Until then a copy under another key whose header lost the merge was merged at the unlock, so a holder of the vault key from before a key replacement that kept the password could put content into the vault without a question.
- **2026-12-24** · review of the 2026-12-23 fixes · The explicit steps are named: the accept of the key-offer prompt, and the password re-entered while unlocked after a key mismatch, which takes copies under other keys whether or not they were offered. "An explicit step in which the user enters the master password for that purpose" did not say that the re-entry takes copies that were never offered.
- **2026-12-24** · review of the 2026-12-23 fixes, second pass · The restore that replaces an unopenable file during a key mismatch is named as the re-entry it is (its password, when it opens the file, takes copies under other keys too).

## 3. Keys

- **2026-11-28** · security review 2026-11-28 L-29 · To revoke a password that may be known, the password change and the rotation are done as ONE operation with one save (`change_password_and_rotate`). Rotating first and changing the password afterwards left a file that has the new key under the old password in the sync folder and its backups.
- **2026-11-28** · owner decision · A rotation also re-seals every attachment under a fresh id and key (03 §1.2), after which the old blobs are deleted.
- **2026-11-30** · owner decision; security review 2026-11-28 L-39 · `local_state_tag` was added.
- **2026-12-04** · owner decision; security review 2026-12-04 I-28 / M-03 · `local_state_mac_key` and `local_state_mac` were added to authenticate an application's per-vault local state.
- **2026-12-23** · spec aligned to code · "What rotation cannot reach" named "backups in `backups/`". Backups are not in the package: each Mac keeps its own in a local folder (03 §1; vault-sync `SyncedVault::set_backups_dir`). The sentence now says so.

## 4. Body records

- **2026-10-30** · The item-level `kind` was removed: categories were replaced by template tags. Writers omit the key and readers keep it as an unknown key. The field kind "number" was removed the same day; an old "number" reads as an unknown kind and is preserved.
- **2026-10-31** · The per-attribute stamps `title_modified_at`, `favorite_modified_at`, `tags_modified_at` and `icon_modified_at` were added (optional, no bump).
- **2026-10-31** · The field `id` became required, and a field `name` became a label that need not be unique and may be empty. It was "unique within item" before field ids.
- **2026-10-31** · The field kind "section" was added (new enum string, no bump).
- **2026-11-01** · `attachments` is kept sorted by `(added_at, id)` in memory and on disk.
- **2026-11-03** · A fresh tombstone keeps its content for the Recently Deleted window and is stripped later (02 "Recently Deleted").
- **2026-11-07** · The field `icon` was added (optional, no version bump).
- **2026-11-15** · The field kind "pin" was added (new enum string, no bump).
- **2026-11-16** · A field `icon` may be any identifier of the bundled Lucide catalog. It was the 40 `icon::SYMBOLS` only.
- **2026-11-26** · security review M-01 (02 guarantee 6); spec aligned to code 2026-11-27, bug hunt N1 · A merge that carries a `created_at` into our record changes that record, so it restamps and reports `updated` like any other change. Before M-01 a differing created_at alone was carried silently.
- **2026-11-27** · security review 2026-11-26 L-02 · The merge never adopts a header that lacks the stamp, since no manifest vouches for it as a change (03 §5). The spec gave no date; the sentence entered it with commit `4de3f4c` of 2026-11-27.
- **2026-11-27** · security review 2026-11-26 I-04; owner decision 2026-11-27 · The manifest binds the whole header and the unknown keys (`header_digest`, `record_digest`, `extras_digest`).
- **2026-11-30** · security review 2026-11-28 M-06; owner decision 2026-11-30 · The manifest binds the bytes of every record (`record_hash`). The pair `(id, modified_at)` alone identified a record, and two devices that each merged a different version of the other's file both stamped `max + 1` with different content, so either record could replace the other in a saved file without the key (the M-01 splice again). This also closed the three-device pair reuse of bug hunt 2026-11-27 N7, the same-millisecond case and the `u64::MAX` saturation case.
- **2026-12-04** · security review 2026-12-04, found by the pinned duplicate-id tests · The ids of the manifest's entries must be strictly increasing; an id listed twice is `Malformed`. Such a manifest used to open, and someone without the key could then reorder the two records to choose which version of the item a device read. A reader tightening, no format change.
- **2026-12-23** · spec aligned to code · §4 "Unknown `kind` strings on items and fields" and §9 "New enum strings (slot kind, item kind, field kind)" still treated the item `kind` as an enum string kept in `kind_raw`. Only a field has `kind_raw`; the reader does not look for an item `kind`, which is an ordinary unknown key (ItemPlain; `format.rs` module docs). §4 now says so and §9 lists slot kind and field kind (the §9 change is logged here with its §4 twin).
- **2026-12-23** · spec aligned to code · `removed_fields` said "cap 64" without saying when. The cap (`FIELD_TOMBSTONE_CAP`) is applied only inside a merge, and only over markers whose field neither side still holds; a file carrying more markers is read and written back whole. The line now says so.

## 7. Errors

- **2026-11-19** · spec aligned to code · The paragraph on which error is reported was aligned to the code: `WrongPassword`, `NoUsableSlot`, `Malformed` for structural damage, and `Tampered(Header)` and `TamperKind::ItemCount` never produced.
- **2026-11-28** · security review 2026-11-28 I-17 · A `Malformed` text quotes at most 64 characters of a value read from the file, and a duplicate key inside a decrypted map is reported without the key. A 2.1 MB file used to give a 5.2 MB error string.
- **2026-12-02** · `RestoreRefused(RestoreRefusal)` was added.
- **2026-12-04** · security review 2026-12-04 I-35 · `ResealRefused(ResealRefusal)` was added.

## 8. Test vectors

- **2026-12-23** · The committed vectors are at format 5. The phase 1 vectors were at format 1 and were replaced.

## 9. Versioning

- **2026-11-19** · spec aligned to code · `HistoryEntry`, `FieldTombstone` and `AttachmentTombstone` have no extras and drop unknown keys.
- **2026-12-19** · New vaults are written as 5.
- **2026-12-19** · The normal form of an item drops a derived entry whose value's field-form id is marked (the spec called it "the rule of 2026-12-19").
- **2026-12-22** · owner decision ("We don't need to support old format nor keep legacy code") · Formats 1 to 4 are removed. Commit `bc31ec9` is the last build that reads and upgrades them.
- **2026-12-22** · `v5-rich.vault` and `v5-fleet.vault` were upgraded from builds at 4.
- **2026-12-23** · The removal of formats 1 to 4 was carried out: they are no longer read, and the 17 fixture files `v1-*` to `v4-*` were deleted.
- **2026-12-23** · `v5-unstamped.vault` was added.
- **2026-12-23** · spec aligned to the other specs · Two references to `03 §5 "Format 5"` in the list of what a format 5 file can still carry named a paragraph that 03 does not have; they now name `03 §5` "History", "Item merge, ties and restamp" and "both live".
