# 01 — Vault file format & cryptography

File extension: `.vault`. Since 2026-10-30 a vault is a macOS package directory `<name>.vault/` (03 §1) whose `vault.bin` is the file described here; attachments (v1.1) live in `<name>.vault/attachments/` and backups in `<name>.vault/backups/`.

All integers big-endian. All CBOR is canonical (RFC 8949 §4.2.1) so byte-equality means content-equality.

## 1. Layout

```
offset  size   field
0       4      magic              b"RVLT"
4       2      format_version     u16, 1 to 5 (§9; new vaults are written as 5 since 2026-12-19)
6       4      header_len         u32
10      N      header             CBOR map (plaintext)
10+N    *      body               CBOR array of Record (to EOF)
```

Parsers reject: wrong magic, `format_version > SUPPORTED`, `format_version` 0 (`UnsupportedVersion(0)`; the minimum is 1), `header_len` beyond EOF, trailing bytes after the body array, an empty body or a manifest that is not the last record (`Malformed`). (spec aligned to code 2026-11-19) Two map keys are the same key when their canonical encodings are equal, and such a pair is `Malformed` in every map that keeps unknown keys, in every version (security review 2026-11-28 L-26: the check used to compare keys as written, so two spellings of one key passed the parser and were then written as a duplicate this build's own parser rejects). An unknown key or value a reader preserves must also read back, after the writer emits it, as something the writer emits identically; a map holding one that does not (for example a bignum tag over an indefinite-length byte string, which re-reads as a plain integer) is `Malformed` at parse, in every map, plaintext or decrypted, and every version, and the message names no entry. An accepted file therefore always re-parses after this build writes it. **Parse bounds** (security review 2026-11-28 L-28 and the review of its fix, 2026-11-29): before any part of a file is decoded into a value tree, and before any key is used, an allocation-free walk over the CBOR heads rejects as `Malformed`: a header longer than 1 MiB (`MAX_HEADER_LEN`; the largest real header, 200 enclave slots, is about 29 KiB; a `header_len` past EOF stays `Truncated`); a header map or body array of indefinite length (every build writes them definite; indefinite containers further in still parse); a body array that declares more than `body_len / 64` records (`MIN_RECORD_LEN`: the smallest record that can authenticate, an empty vault's manifest record, is 65 bytes); unknown entries of one plaintext map that together exceed 64 KiB as encoded, 4 096 CBOR items or a nesting of 16 (arrays, maps and tags each count; an entry is exempt only when its key is a known name of that map and its value holds no array or map, so a ciphertext of any size passes); and unknown entries of the whole file that together exceed 1 048 576 CBOR items. A known key of a map that appears a second time in that map (header, `kdf`, a slot, an item record, the manifest record) is `Malformed` at that entry, before its value is read (bug hunt 2026-11-30 F1: known keys were not counted and repeats were not noticed, so a record repeating `"t": 0` twenty million times was decoded whole, about 1.6 GB and 2.8 s for a 57 MiB file, before the duplicate check refused it). In a record only `ct` is exempt from the unknown-entry caps at any size: an entry under `t`, `id`, `modified_at` or `nonce` longer than this build writes it counts as an unknown entry of that record (a 57 MiB manifest-record `id` used to be accepted at 242 MiB). A header holds at most 256 key slots of all kinds together, opaque ones included (`MAX_SLOTS`; more is `Malformed`, and no call adds a slot past 256: `try_add_enclave_slot` returns an error there, while the older `add_enclave_slot` has no error channel and panics). **Header margin**: over the header map, its `kdf` map and every element of `slots`, the bytes of entries with an unknown key, of known keys whose value holds an array or map, of known keys longer than the longest this build writes for them, and of `slots` elements that are not maps may total at most `MAX_HEADER_LEN − 64 KiB` (983 040 bytes); more is `Malformed`. Everything else a header can hold is known keys at known sizes, at most 40 442 bytes with 256 slots (asserted at compile time to fit the 64 KiB reserve), so the longest header that parses is 1 023 482 bytes and no call or sequence of calls (the first-save stamp, an upgrade, a rotation, slot adds, a password change, a merge adoption) can turn a header that parses into one this build refuses, whoever wrote it (security review of format 4, 2026-11-30: an unstamped pre-3 header padded with about 7 400 fake password slots to exactly the cap opened with the real password, and the next save, upgrade or rotation wrote an unreadable vault). The pre-scan also charges up front the byte a canonical rewrite adds to an indefinite-length array or map of 256 or more elements. The header is then decoded as one item and the body one record at a time. Decrypted maps (ItemPlain, fields) are not capped, since they are authenticated and a cap would let a newer build's larger item lock this build out of the vault. A hostile 57 MiB file that used to cost 2 to 6 s and 2 to 5 GiB at parse is now refused at once; the worst structurally valid 64 MiB files parse in 1.1 to 1.4 s at about 110 MiB (minimal records plus unknown entries at the file cap; re-measured 2026-11-30, correcting "about 1 s at under 100 MiB"). These bounds are part of the forward-compatibility contract of §9: a future writer whose header or unknown entries exceed them is not preserved by this build but refused as `Malformed`.

## 2. Header (plaintext CBOR map)

```
{
  "vault_id":    bytes(16)     UUIDv4, random at creation, never changes
  "created_at":  u64           unix seconds
  "kdf": {
    "alg":       "argon2id"
    "m_cost":    u32           KiB, default 65536 (64 MiB)
    "t_cost":    u32           default 3
    "p_cost":    u32           default 4
    "salt":      bytes(32)     random
  }
  "slots": [ KeySlot, ... ]   at least one
  "slots_modified_at": u64     optional (v1.1); unix millis of the last change to slots or kdf; SET AT CREATION too (so every new vault has a digest-bound header, §4); merge takes the newer header (03 §5). A writer that saves a header without `slots_modified_at` stamps it with 1 and its own device id on that save (security review 2026-11-26 L-02): 1 is the smallest stamp, so the save loses every header merge against a real slot change, and the manifest binds the header (§4) from the first save on; the in-memory header stays unstamped until re-unlocked. Only the committed unstamped fixtures and files never saved by a v1.1 build remain unstamped
  "slots_device_id": bytes(16)  optional (v1.1); device that made that change; merge tie-break (03 §5)
  "key_epoch":   u64           version 4 only (owner decision 2026-11-30); how many times the vault key has been replaced; absent reads as 0 and writers omit it while it is 0; every rotation (`rotate_vault_key`, `change_password_and_rotate`, `replace_attachment_refs_and_rotate`, 02) adds 1, saturating; an explicit `"key_epoch": 0` in a version 4 header is `Malformed` (absence is the only spelling of 0); ranked in the header merge right after `format_version` (03 §5), so the header of an honest device that has not yet seen a rotation loses to the rotated one whatever its stamp. It is a count authenticated only by its own file's key, not a causal order and not revocation: someone holding the old password and an old file can re-seal that file with any epoch and stamp (a device adopts it only if a user unlocks that file with the old password, and a device still on the old key adopts it silently), and a stale device that itself rotates twice, or once with a later stamp, wins too. A `LockedVault`'s epoch is unauthenticated until unlock and must not be acted on. It is a known key for the parse bounds of §1 in every version. In a file below version 4 the key is never interpreted (the epoch reads as 0), this build writes no epoch of its own there; a rotation of such a vault first moves it to version 4 (§9) and then counts, ending at epoch 1; a key of that name written into a version 3 file by someone else is an ordinary unknown key (preserved and digest-bound like any other, and dropped by the upgrade to 4, where the name becomes a known key and the epoch starts at 0): only the version 3 and 4 manifests bind the whole header, and the ratchet is defined for 4 alone
}
```

KDF acceptance range (`kdf::MAX_T_COST`, `MAX_P_COST`, `MAX_M_COST_KIB`): every parameter must be non-zero, `t_cost <= 16`, `p_cost <= 64`, `m_cost <= 1_048_576` KiB (1 GiB), and `m_cost >= 8 × p_cost` KiB (the one combination rule of the pinned `argon2` crate that the ranges did not imply; security review 2026-11-28 I-26: such a header used to pass the parser and fail only at unlock). The parser rejects anything outside as `Malformed` before any Argon2 run, so a hostile header cannot make unlock allocate or iterate without bound; creation enforces the same range. The defaults and calibration (§6) stay inside it. (spec aligned to code 2026-11-19)

### KeySlot

```
{
  "id":          bytes(16)     UUIDv4
  "kind":        "password" | "enclave" | "passkey" | "recovery"
  "nonce":       bytes(24)
  "wrapped_key": bytes(48)     XChaCha20-Poly1305( vault_key ) → 32 ct + 16 tag
  "created_at":  u64
}
```

- `password` slot: KEK = `Argon2id(password_utf8_nfc, salt, m,t,p) → 32 bytes`. The password is NFC-normalised before hashing.
- `enclave` slot (phase 4): KEK is a random 32-byte key held in the Keychain, access-controlled by Touch ID. The slot itself is identical in structure.
- `passkey` slot (post-phase-5, macOS 15): extra keys `credential_id: bytes`, `prf_salt: bytes(32)` (random, static per slot), `rp_id: tstr`. KEK = `HKDF-SHA256(ikm = prf_output, salt = vault_id, info = "vault/slot/passkey/v1")` where `prf_output` is the 32-byte WebAuthn PRF result for `prf_salt` from the passkey assertion. The password slot stays; either factor unlocks. The PRF output must be identical on every device that holds the synced passkey; verify this before relying on cross-device unlock. Not yet implemented: the code has no `Passkey` slot kind, so a `passkey` slot parses as an opaque slot of kind `Other` (kept verbatim, skipped at unlock). (spec aligned to code 2026-11-19)
- `recovery` slot (v2): reserved.

AAD for unwrapping any slot: `magic || format_version || vault_id || slot.id || slot.kind`. The header's slots and `format_version` are therefore one unit: a merge adopts the format version together with the slots (03 §5; bug hunt 2026-10-31). Tampering with KDF params does not break unwrap (they're not in AAD by design — otherwise you can't rotate them); it just makes derivation produce the wrong KEK and the tag fails. Tampering with `vault_id` fails every slot. Once a file carries `slots_modified_at`, the KDF params and slots are additionally bound through the manifest's `header_digest` (§4), so tampering with them is detected via the manifest on the `unlock_with_key` path (`Tampered(Manifest)`); on the password path an in-range KDF edit still surfaces as `WrongPassword` because the slot unwrap fails before the manifest is reached; an out-of-range edit is `Malformed` at parse (range above). (spec aligned to code 2026-11-19)

A conflicted copy that is opened with the master password (03 §6) can hand the session its key and header the same way the vault file can, when its header wins the merge (03 §5). A copy opened that way proves only that someone who knew this password once wrapped its key. So since 2026-12-22 (owner decision on review W-b) a plain unlock never changes the vault key because of a copy: it leaves such a copy in place and offers it (03 §6 "Key offers"), and the key is taken only at an explicit step in which the user enters the master password for that purpose. vault-sync then reports `KeyChangedByConflictCopy`, so the app removes this Mac's Touch ID setup and tells the user, who enables Touch ID again (format 5 package 5, review W-b, 2026-12-21; from then until 2026-12-22 the unlock itself took the key).

Multiple `password` slots are allowed in the format but v1 UI exposes one; below version 3 only those the password in use verifies survive an unlock of a never-stamped file and any rewrite of the slots (upgrade, password change, rotation).

Slot ids must be unique within a header; a duplicate is `Malformed`. **Verified password slots below version 3 (security review 2026-12-04 L-52; before, password slots planted in a never-stamped pre-3 file survived unlock, save, upgrade and rotation and were bound into the authenticated header).** A `password` slot of a file below version 3 is kept only when verified: the KEK of the password used unwraps it to the vault key in use. An unlock that opened a password slot drops the others from a never-stamped header; `upgrade_format`, `change_password` and every rotation drop them from any header below 3, stamped or not. An unlock through another slot kind or the vault key keeps them all (dropping them would save a file no password opens); the version moves only through password-taking calls, which filter. A password whose slot unwraps to a key that is not this vault's key is a tamper error, not `WrongPassword`: the slot opens, so the password is right, and the first record in id order then fails under that key, `Tampered(Item(id))`; a vault with no items reports `Tampered(Manifest)` (spec aligned to code 2026-12-05, bug hunt 2026-12-05 L1, owner decision; this said `WrongPassword`; building such a slot needs the password's KEK). Version 3 and 4 headers keep every password slot. **Other known kinds in a never-stamped file (security scan 2026-12-05 finding 25, owner decision 2026-12-07; before, 255 `enclave` or `recovery` slots planted in a never-stamped pre-3 file survived a password unlock, and the next plain save stamped and bound them: a 36 KiB header, the slot cap reached, backups past about a hundred slots no longer recognised).** An unlock that opened a `password` slot of a file below version 3 whose header carries no `slots_modified_at` also drops every slot of another known kind (`enclave`, `recovery`) from the unlocked vault, because a password verifies none of them and nothing in such a file authenticates them; an unlock through another slot kind or the vault key, a stamped header, and version 3 and 4 keep them. No format change. Accepted cost: a Touch ID enrolment that such a file carries without any stamp (made by a build from before v1.1) is lost at the next password unlock; one made through this build's API stamps the header and is kept. Residuals (security review of the fix, 2026-12-07; neither is reachable from the app or the CLI today, because Touch ID is offered only at the current format, 04 §2, and the CLI has no key-slot unlock): a session opened through an `enclave` slot or the vault key keeps every slot of such a file, and a `change_password` in that session, which must keep enclave slots (02 guarantee 8), stamps the header with the planted ones still in it (measured: 171 of 254 planted slots bound under a real stamp); and, until 2026-12-12, vault-sync's password verification of an already-unlocked key-slot session lifted `PasswordUnlockRequired` (03 §2) while the session kept its unfiltered header, which the next save stamped; closed since (owner decision 2026-12-12): the verification, a restore's own unlock and the first phase of a key replacement now switch the session to the copy the password opened (03 §2), so the slot the session came in through goes with the unverified ones. A stamped peer header from an older build's blind save of a planted file is likewise adopted whole by the header merge, for `enclave` and `recovery` slots as for opaque ones (below); `upgrade_format` and every rotation clear all of these. A rotation's swap set must name every attachment reference exactly once (`ResealRefused`, I-35). A slot whose `kind` is unknown to the reader is kept as an **opaque slot**: `id` and `kind` are read, every other entry is preserved verbatim and re-emitted in the original position, the slot is skipped at unlock, may be removed by id, and is dropped by `rotate_vault_key` like an `enclave` slot. Kind strings match exactly (case and whitespace sensitive). Exception (security review 2026-11-28, follow-up to L-26/L-27): an unlock of a file below version 3 whose header carries no `slots_modified_at` drops its opaque slots from the unlocked vault, because nothing in such a file authenticates them and they can carry planted data; under a stamped header, and in a version 3 file, they stay verbatim and in position. If no usable slot would remain (only reachable through `unlock_with_key`), nothing is removed. `NoUsableSlot` is still decided from the file as it is on disk. Residual: a stamped peer header that carries an opaque slot (an older build's first save of a planted file) is adopted whole by the header merge; `upgrade_format` drops it.

## 3. Keys

```
vault_key   32 bytes, random (OsRng) at creation. Never derived, never exported.
item_key    = HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/item/v1")
manifest_key= HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/manifest/v1")
attach_key  = HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/attachment/v1")   (v1.1)
local_state_tag = HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/local-state/v1")   (owner decision 2026-11-30, security review 2026-11-28 L-39; 32 bytes; never written to the vault file)
local_state_mac_key = HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/local-state-mac/v1")   (owner decision 2026-12-04, security review 2026-12-04 I-28 / M-03; 32 bytes; never stored)
```

`local_state_tag` is not a key: it is a value only a holder of the vault key can compute, which an application stores beside its own per-vault state on this device (never in the vault file, never in the sync folder) and compares for equality, so that a different file carrying the same plaintext `vault_id` cannot be taken for this vault. It reveals nothing usable about `vault_key` (HKDF is one-way) and changes when the vault key is rotated. It needs no format version: it is derived the same way for every version.

`local_state_mac_key` authenticates an application's per-vault local state (owner decision 2026-12-04). `local_state_mac(msg) = HMAC-SHA256(local_state_mac_key, msg)` (RustCrypto `hmac` with `sha2`; verification in constant time through the crate's `verify_slice`). It is exposed only as two operations on an unlocked vault, compute and verify; the key itself never leaves vault-core and is zeroized with the other subkeys. Stated limit: the transient `Hmac<Sha256>` state on the stack is not wiped (hmac 0.12 has no zeroize), like the HKDF state. `local_state_tag` says WHOSE an entry is and can be compared before an unlock; the MAC says the entry was written by a holder of the vault key and can only be checked after one. Nothing in the vault file changes: no format bump. The message layout is the application's (04 §2 for the Touch ID policy entry) and must begin with a fixed ASCII label naming its purpose and version (as the first element of its encoding: 04 §2 uses a CBOR array whose first element is the label) so that a MAC for one kind of entry is never valid for another.

Changing the master password: derive new KEK, re-wrap `vault_key`, replace the password slot. Items are untouched. Rotating `vault_key` itself is a separate explicit operation: a new random key, every item re-sealed under the keys derived from it, the password slot re-wrapped, enclave, recovery and opaque slots dropped. Rotation alone does not lock out someone who knows the password, since the new key is wrapped under the password it is given; to revoke a password that may be known, the password change and the rotation are done as ONE operation with one save (`change_password_and_rotate`, 02), so no file ever exists that has the new key under the old password (security review 2026-11-28 L-29: rotating first and changing the password afterwards left exactly such a file in the sync folder and its backups). Each attachment has its own random key stored inside its item (§4 "Attachments"), so re-sealing the items does not re-encrypt a blob: a rotation also **re-seals every attachment** under a fresh id and key (owner decision 2026-11-28; 03 §1.2), after which the old blobs are deleted. What rotation cannot reach: copies of the old file and old blobs that already left this folder (backups in `backups/`, which are not rewritten, a provider's version history, an attacker's copy).

## 4. Body records

```
Record = ItemRecord | ManifestRecord
```

Exactly one `ManifestRecord` per file; it is the **last** record. Zero or more `ItemRecord`s before it.

### ItemRecord

```
{
  "t":           "item"
  "id":          bytes(16)     UUIDv4
  "modified_at": u64           unix millis of the newest field/metadata change
  "nonce":       bytes(24)
  "ct":          bytes         XChaCha20-Poly1305( CBOR(ItemPlain) )
}
```

AAD = `vault_id || item.id || modified_at_be64 || format_version_be16`.

`id` and `modified_at` are plaintext so `vault-sync` can decide whether a merge is needed without decrypting, and so the manifest check works. Everything else is inside `ct`.

### ItemPlain (encrypted payload)

```
{
  "kind":        (removed 2026-10-30: categories replaced by template tags; writers omit it, readers keep it as an unknown key)
  "title":       tstr
  "deleted_at":  u64 | null     tombstone when non-null; fields may be empty then (since 2026-11-03 a fresh tombstone keeps its content for the Recently Deleted window and is stripped later; 02 "Recently Deleted")
  "device_id":   bytes(16)      device that made the latest change
  "favorite":    bool
  "tags":        [tstr]
  "icon":        { "kind": tstr, "value": tstr, "color": tstr (optional) }   (v1.2, optional, no version bump; app-interpreted icon choice, e.g. kind "symbol" | "logo" | "image"; core validates types only; unknown keys inside the map are preserved; writers omit the key when there is no icon, readers treat missing or null as none; merge treats it as item metadata that travels with the metadata winner)
  "title_modified_at": u64, "favorite_modified_at": u64, "tags_modified_at": u64, "icon_modified_at": u64   (2026-10-31, optional, no bump: per-attribute stamps so concurrent edits of different attributes on two devices both survive (03 §5); each is set by `update` when that attribute changes, monotone like field stamps; a missing stamp reads as the item's `modified_at`, and the first mutation of an item without stamps pins each missing stamp at the item's `modified_at` before that mutation, so later edits of other parts of the item cannot make an untouched attribute look freshly edited; `item.modified_at` is the maximum of every field and attribute stamp)
  "created_at":  u64   (v1.3, optional, no version bump; unix millis the item was created; writers omit the key when unknown, readers treat missing or null as unknown and any other non-integer as Malformed; immutable metadata: a merge keeps the minimum of the two known values, or whichever side has one; since 2026-11-26 (security review M-01, 02 guarantee 6) a merge that carries a `created_at` into our record changes that record, so it restamps and reports `updated` like any other change (spec aligned to code 2026-11-27, bug hunt N1; before M-01 a differing created_at alone was carried silently))
  "fields":      [Field]
  "attachments": [AttachmentRef]   (v1.1, empty in v1)
  "removed_attachments": [{ "id": bytes(16), "removed_at": u64 }]   (v1.1, optional; tombstones so a removal survives merge, capped at 64 only during a merge and only for markers neither side still references, see 03 §5; purged with item tombstones)
  "history":     [HistoryEntry]    last 10 `password` or `pin` values, optional; version 5: ten per field, ranked by (`replaced_at`, `rev`), with entries of a removed field or without `field_id` sharing one group of ten; newest first; one entry per `rev`; `replaced_at` ≤ the item's `modified_at`
  "removed_history": [u64]         optional; `replaced_at` stamps of history entries the user deleted (never the value), cap 10 newest, purged with item tombstones; version 5: kept and read as a legacy list (it removes only an entry whose derived `rev` it names, design §3), never added to
  "removed_history_ids": [{ "rev": bytes(16), "removed_at": u64 }]   (version 5, optional; deletion markers by entry id, one per `rev`, newest first, `removed_at` ≤ the item's `modified_at`; capped only during a merge, at max(256, 10 × (password and PIN fields + 1)), and only for markers neither side still holds; purged with item tombstones; design §4 and Revision 4)
  "removed_fields": [{ "id": bytes(16), "removed_at": u64 }]   (version 2, optional; field removal tombstones, newest first, cap 64, written only when non-empty, purged with item tombstones; 03 §5)
}

Field = {
  "id":          bytes(16)      required in version 2 (2026-10-31); the field's stable identity, random v4; derived for version 1 files (§9)
  "name":        tstr           a label, NOT unique within an item and may be empty (2026-10-31; was "unique within item" before field ids); e.g. "Username", "Password", "totp", "url", "notes", or user-defined
  "kind":        "text" | "password" | "pin" | "totp" | "url" | "notes" | "email" | "date" | "month_year" | "section"   ("pin" added 2026-11-15, new enum string, no bump: a masked secret like "password" that is expected to be short, any characters; sensitive; set_field writes history and merge keeps the conflict loser exactly as for "password"; older readers keep it as an unknown masked kind. "number" removed 2026-10-30; an old "number" reads as an unknown kind and is preserved. "section" added 2026-10-31, new enum string, no bump: a visual heading; name is the heading text, value is empty and ignored (core stores it as given); never sensitive; skipped by CSV export and search; set_field on it writes no history; merges by id and stamp like any field; older readers keep it as an unknown kind)
  "value":       tstr           for "totp": full otpauth:// URI
  "modified_at": u64            unix millis
  "section":     tstr | null    optional grouping label
  "icon":        tstr           (2026-11-07, optional, no version bump; app-interpreted symbol name, any identifier of the bundled Lucide catalog since 2026-11-16 (was the 40 `icon::SYMBOLS` only), e.g. "KeyRound"; the fixture's "key" is deliberately a name the app does not know; core validates the type only, a non-string non-null value is Malformed; writers omit the key when there is no icon, readers treat missing, null or "" as none; part of the field, so it merges with the field by id and stamp (03 §5) and a change to it alone restamps the field like a name or value change; older readers keep it as an unknown key)
  "rev":         bytes(16)      required in version 5: the id of the field's current VALUE; random v4 for a value written at 5, derived (UUIDv5) for a value that existed before the upgrade (§9); never shown, logged or exported. Below 5 the name is an ordinary unknown key
  "prior":       [[bytes(16), u64]]   version 5, optional: (rev, stamp) of the values this one descends from or has beaten, one pair per rev, never its own, newest first, at most 32, stamps ≤ the field's `modified_at`
}

HistoryEntry = { "value": tstr, "replaced_at": u64, "field_id": bytes(16) (version 2, optional; the field the value belonged to), "rev": bytes(16) (required in version 5: the id of the value it preserves, the entry's identity) }
AttachmentRef = { "id": bytes(16), "name": tstr, "size": u64, "key": bytes(32), "chunk_nonces": [bytes(24)], "added_at": u64 }
```

`attachments` is kept sorted by `(added_at, id)` in memory and on disk (since 2026-11-01). Any order is accepted on read and normalised without a restamp, so a merge of a vault with its own copy is a no-op and two devices serialise the same bytes.

### Attachments (v1.1, no version bump)

One immutable encrypted blob per attachment at `<name>.vault/attachments/<id as 32 lowercase hex>.bin` (package layout, 03 §1). The item keeps only the `AttachmentRef` inside `ct`, so names, sizes and keys are encrypted and the reference is authenticated with the item. Replacing a file is a new id; blobs are never rewritten.

```
chunk_size   = 1 MiB (1_048_576 bytes); the last chunk may be shorter; a 0-byte file has one empty chunk
chunk_count  = len(chunk_nonces) = ceil(size / chunk_size), at least 1
blob         = ct_0 || ct_1 || ... || ct_{n-1}          (each ct_i = plaintext chunk + 16-byte tag)
ct_i         = XChaCha20-Poly1305(key = ref.key, nonce = ref.chunk_nonces[i], plaintext = chunk_i,
                 AAD = vault_id || ref.id || i_be32 || chunk_count_be32 || attachment_version_be16)
attachment_version = 1   (constant, independent of the file's format_version, so a future FORMAT_VERSION bump never invalidates existing blobs)
```

`ref.key` is 32 random bytes from `OsRng` per attachment. The derived `attach_key` in §3 is reserved and unused in v1.1. The AAD binds every chunk to its vault, attachment, position and total count, so chunks cannot be swapped, reordered, truncated or moved between vaults; a short or long blob fails on the chunk count. Maximum `size` is 100 MB (100_000_000 bytes); larger files are refused before encryption. Readers and writers stream chunk by chunk and never hold a whole blob in memory.

`vault-core` exposes `attachment::seal(vault_id, ref, reader, writer) -> (ref, bytes_written)` (consumes the ref: one ref, one seal; a retry needs a new ref so nonces are never reused) and `attachment::open(vault_id, &ref, reader, writer)` streaming helpers (bytes in, bytes out; no I/O). Every write path validates a ref (size ≤ cap, nonce count = chunk count) so an unreadable ref can never be written. Phase: `v1-attach.vault` fixture with one item carrying two attachments (empty file, 3-chunk file) plus their blobs under `tests/fixtures/v1-attach.vault.attachments/`.

Unknown `kind` strings on items and fields are not errors: the reader keeps the original string (`kind_raw`) and the writer re-emits it. Apps treat a field of unknown kind as sensitive (masked) because a newer version may have added a secret kind.

Field `modified_at` is the merge unit (see `03-sync.md`). An item's top-level `modified_at` must equal `max(field.modified_at, deleted_at, metadata change)`; parsers do not enforce this but merge relies on it, so the writer must maintain it.

### ManifestRecord

```
{
  "t":      "manifest"
  "nonce":  bytes(24)
  "ct":     bytes     XChaCha20-Poly1305( CBOR([ [id, modified_at], ... ] sorted by id) )
}
```

`ct` = XChaCha20-Poly1305(CBOR([[id, modified_at] | [id, modified_at, extras_digest], ...] sorted by id)). AAD = `vault_id || item_count_be32 || format_version_be16 [|| header_digest(32)] [|| record_digest(32)]`. Encrypted with `manifest_key`.

**Version 3** (security review 2026-11-26 I-04, 2026-11-27): `header_digest` is always present and is SHA-256 of the canonical re-encoding of the whole parsed header map (every known key, `created_at` included, every slot in header order, opaque slots verbatim, every unknown key); for a canonical file this equals the bytes at offsets 10..10+header_len. `record_digest` is always present: `extras_digest` of the ManifestRecord's own unknown keys. `extras_digest(m)` = SHA-256 of the canonical CBOR of the map of unknown keys (`a0` when empty). A manifest entry carries a third element, `extras_digest` of its ItemRecord's plaintext unknown keys, iff that record has any; absence means none. On unlock, after the pair check, a record whose unknown keys do not match its entry (digest present/absent or different) is `Tampered(Item(id))`, first in id order; a three-element entry in a version 1 or 2 file is `Malformed`. The prefix (`magic`, `format_version`) and the record order are not digested: the version is in every AAD and records are compared as a sorted set. Every plaintext byte of a v3 file is thereby bound except the encoding form and the record order, both content-neutral. Tamper map: `created_at`, any header key, kdf, slots, stamp, manifest-record key → `Tampered(Manifest)`; item-record unknown key → `Tampered(Item(id))`. A v3 file relabelled 2 or 1 opens nothing on either path: every AAD binds the version, so the password path and the key path both report `WrongPassword` (the 2026-11-21 L1 rule: nothing authenticates under the key); relabelled above `FORMAT_VERSION` it is `UnsupportedVersion`. Fixtures: `v3-basic.vault`, `v3-meta.vault` (password `correct horse battery staple`).

**Version 4** (2026-11-30, security review 2026-11-28 M-06, owner decision): every manifest entry binds the bytes of its record. An entry is `[id, modified_at, record_hash]`, or `[id, modified_at, record_hash, extras_digest]` when the record has unknown keys, where `record_hash = SHA-256(nonce || ct)` of that ItemRecord, 32 bytes, over the bytes as stored. Everything else is as in version 3 (same AADs with the version in them, same `header_digest` over the whole header, which now also covers `key_epoch`, same `record_digest`). On unlock, after every record has authenticated under the item key (a failure there is `Tampered(Item(id))` as before) and the `(id, modified_at)` pairs match, a record whose `record_hash` differs from its entry is `Tampered(Manifest)`; an entry of any other shape in a version 4 file, or a four-element entry in a file below 4, is `Malformed`. The file's version decides how a three-element entry is read (in version 3 the third element is an `extras_digest`, in version 4 a `record_hash`; both are 32 bytes); since every AAD binds the version, a relabel cannot make one read as the other: a version 4 file relabelled 3, or the reverse, opens nothing on either path. All record hashes are compared before any `extras_digest`, so a whole record swapped for another authentic one of the same pair is `Tampered(Manifest)` even when the two differ only in record-level keys, while editing those keys in place stays `Tampered(Item(id))`. Why: the pair `(id, modified_at)` alone identified a record, and two devices that each merged a different version of the other's file both stamped `max + 1` with different content, so either record could replace the other in a saved file without the key (the M-01 splice again). With the hash in the entry a record can only be replaced by itself. The merge restamp of 03 §5 stays: convergence still needs it. This also closes the three-device pair reuse of bug hunt 2026-11-27 N7, the same-millisecond case and the `u64::MAX` saturation case. Fixtures: `v4-basic.vault`, `v4-meta.vault` (unknown keys at every site, written by a key holder), `v4-epoch.vault` (`key_epoch` 2 after two rotations).

**Versions 1 and 2 (v1.1 rule, frozen):** entries are two elements, `record_digest` is never present, and `header_digest` (v1.1, owner-approved 2026-10-30) is appended **only when the header carries `slots_modified_at`**: `SHA-256(canonical CBOR of { "kdf": <kdf map>, "slots": [<slot maps, in header order, including opaque slots>], "slots_modified_at": u64, "slots_device_id": bytes(16) if present })`, 32 bytes. Files without the stamp (every v1.0 file and the unstamped fixtures, e.g. `v1-basic`, `v1-empty`; `v1-stamped`, `v1-icon`, `v1-meta`, `v2-basic`, `v2-field-icon`, `v2-meta` and `v2-trash-legacy` carry it) keep the exact old AAD and stay byte-identical. (spec aligned to code 2026-11-21) Because the manifest is sealed under a key derived from `vault_key`, only a device holding the vault key can produce a header that verifies: a stripped, re-stamped, replaced or spliced header fails the manifest tag on every unlock path, including `unlock_with_key`. This is what makes the header merge in `03` §5 safe against a file-writing attacker. The merge never adopts a header that lacks the stamp, since no manifest vouches for it (03 §5, L-02). Fixture: `v1-stamped.vault` (header with stamp, device id and digest-bound manifest).

On unlock, the decrypted manifest must match the `(id, modified_at)` pairs of the item records exactly. Mismatch → `VaultError::Tampered(TamperKind::Manifest)`. The ids of the manifest's entries must also be strictly increasing: an id listed twice, which only a holder of the vault key can seal, is `Malformed` in every version, checked after the pair and record-hash comparison; record order in the body stays free (security review 2026-12-04, found by the pinned duplicate-id tests: such a manifest used to open, and someone without the key could then reorder the two records to choose which version of the item a device read; a reader tightening, no format change, since every writer of ours emits ids in increasing order). This catches an attacker dropping items, duplicating items, or rolling an item back to an older ciphertext they captured earlier.

## 5. Nonces and randomness

All nonces are 24 bytes from `OsRng`. Never derived, never counted. A fresh nonce on every write of every record.

## 6. KDF calibration

`KdfParams::calibrate(target: Duration) -> KdfParams` — start at defaults, double `m_cost` until a single derivation takes ≥ target (default 500 ms) or hits 1 GiB. Run on vault creation and offered in settings. Params are per-vault; a vault created on a fast machine is slower to open on a slow one, which is acceptable.

## 7. Errors

```rust
pub enum VaultError {
    BadMagic,
    UnsupportedVersion(u16),
    Truncated,
    Malformed(String),           // CBOR / structural
    WrongPassword,               // every password slot failed to unwrap
    NoUsableSlot,                // no slot of a kind this version can unlock (decided from plaintext, before Argon2)
    Tampered(TamperKind),
    FieldNotFound,               // field operation: no such field id / name (not a file error)
    AmbiguousField,              // set_field_named: more than one field has the name
    RestoreRefused(RestoreRefusal),   // restore_content_from refused the backup, nothing changed: OtherVault | OtherKey | StampExhausted (02 "merge", 03 §4; 2026-12-02; not a file error)
    ResealRefused(ResealRefusal),     // replace_attachment_refs_and_rotate refused its swap set, nothing changed: Missing | Unknown | Duplicate, each naming the first (item, attachment) pair (§3, 02; security review 2026-12-04 I-35; not a file error)
    StaleKeyEpoch,               // merge_from refused, nothing changed: the versions differ and the vault at the newer one holds the lesser key_epoch, or an equal key_epoch and another vault key (2026-12-21); upgrade the vault at the older version first (§9 "Version 5", 02 "merge", 03 §5; 2026-12-19; not a file error)
}
pub enum TamperKind { Header, Item(Uuid), Manifest, ItemCount }   // Header and ItemCount are reserved: never produced
```

Format 5 adds only `StaleKeyEpoch`. Its other refusals are `Malformed`. Their fixed texts hold at most the item id, never a value id or a value, and nothing is changed:

- an `insert` of an id the vault already holds;
- a history deletion of an entry that is its field's current value;
- an unknown history entry;
- a vault below 5 merging a format 5 peer whose header carries no stamp.

`restore_content_from` returns `UnsupportedVersion(5)` for a format 5 backup into a vault below 5 (02, 03 §4).

`WrongPassword` and `Tampered(Header)` are indistinguishable at the crypto level (both are AEAD tag failures on slots). Report `WrongPassword` when at least one password slot exists and all fail, and the header parsed cleanly; report `NoUsableSlot` when there is no password slot at all (for example a file written by a newer version whose slot kinds this version does not know); structural damage (including a short or garbled header) is `Malformed`, and `Tampered(Header)` is never produced; a change of item count is caught by the manifest and reported as `Tampered(Manifest)`, so `TamperKind::ItemCount` is never produced either. (spec aligned to code 2026-11-19) Do not try to be cleverer than that. A `Malformed` text quotes at most 64 characters of a value read from the file (the 64 count the debug form, its opening quote included), debug-escaped and followed by `…`; a duplicate key inside a decrypted map is reported without the key (security review 2026-11-28 I-17: a 2.1 MB file used to give a 5.2 MB error string).

## 8. Test vectors

Phase 1 must commit:

- `tests/fixtures/v1-basic.vault` — password `correct horse battery staple`, 3 items (login with totp, note, card), created with fixed KDF params `m=8192,t=1,p=1` so tests are fast.
- `tests/fixtures/v1-empty.vault` — same password, 0 items.
- A test that regenerates `v1-basic` from a fixed seed and asserts byte-equality is **not** required (random nonces), but a test that parses, unlocks, and asserts the item contents is.

## 9. Versioning

`FORMAT_VERSION` bumps only on incompatible layout changes. Adding optional CBOR map keys is **not** a bump; readers ignore unknown keys, writers preserve unknown keys they read (store them as `Vec<(Value, Value)>` extras on each struct, except `HistoryEntry`, `FieldTombstone` and `AttachmentTombstone`, which have no extras and drop unknown keys). (spec aligned to code 2026-11-19) A merge preserves an ItemRecord's plaintext unknown keys by the rule in 03 §5 "Record-level unknown keys": they travel with the item winner when the peer's file is version 3 or later and are ignored from an older peer file, where nothing authenticates them (2026-11-27, bug hunt N10). Since 2026-11-28 (security review L-26, L-27, extending the owner decisions of 2026-11-27) the preservation of PLAINTEXT unknown keys holds from version 3 on only: an unlock of a file below version 3, on any path (`unlock`, `unlock_with_kek`, `unlock_with_key`), returns a vault without that file's plaintext unknown keys (header top level, `kdf` map, slots of a known kind, item records, manifest record). The file is verified as it is on disk first and the `LockedVault` is unchanged; unknown keys inside the encrypted ItemPlain, known keys and everything in a version 3 file are kept. The keys stay on disk until the next ordinary save, which writes the file without them (under a stamped header the save reseals the manifest over the header it writes); no save is made just to remove them. Nothing in this project ever wrote such keys. This is how v1.1 adds attachments without a bump. New enum strings (slot kind, item kind, field kind) are also **not** a bump: readers preserve them as described in §2 and §4.

**Version 2** (2026-10-31) adds the required field `id`. A version 1 file is read by deriving each field's id deterministically: UUIDv5 with the item id as namespace over the bytes `"field:" || name || ":" || ordinal`, where ordinal is the number of earlier fields in that item with the same name, as unpadded decimal; ids present in a version 1 file are kept; a duplicate id within an item is Malformed. A save never changes a file's version, because every slot AAD binds the version (§2): a version 1 file stays version 1 and merely gains explicit ids, `removed_fields` and `field_id` as keys older builds preserve as extras. `UnlockedVault::upgrade_format(password, now)` moves a file to version 2 by re-wrapping the password slots; it drops enclave, recovery and opaque slots (same contract as `rotate_vault_key`), so Touch ID must be re-enrolled; the app runs it automatically on the next password unlock of a version 1 file and says so; the CLI exposes it as an explicit command. Every version keeps its fixtures: `v2-basic.vault` carries two same-named fields, an empty-named field, a `removed_fields` marker and a history entry with `field_id`; the version 1 regenerators are historical and refuse to run. A merge never lowers a file's version: the header with the greater `format_version` wins regardless of `slots_modified_at`, so an upgrade is never undone; a slot change made on the older version after another device's upgrade (a password change or Touch ID enrolment) is dropped by the merge and must be redone on the upgraded vault.

**Version 3** (2026-11-27, security review I-04) changes no CBOR shape: it binds the whole header and every record's unknown keys through the manifest (§4). A plain save keeps the file's version (slot AADs bind it); `upgrade_format` moves a file to 3 and, as for 2, drops enclave, recovery and opaque slots (Touch ID is re-enrolled). It also drops, without restamping any item, every unknown key the older file did not authenticate, so that a version 3 manifest never vouches for plaintext a file writer without the key could have planted (owner decision 2026-11-27, after bug hunt N10): the record-level keys of every ItemRecord (live or tombstone), the ManifestRecord's own unknown keys, the header's top-level unknown keys (the v1.1 digest never covered them), and the unknown keys inside the kdf map and the kept slot maps, whether or not the header carries `slots_modified_at` (the v1.1 digest covers those maps, §4, but a stamp below version 3 can come from the blind first save of a planted unstamped file, L-02, so it does not prove a key holder wrote them); `vault_id` and `created_at` stay; a file already at 3 is untouched. A merge that adopts a version 3 header into an older vault drops the same classes of its own keys (03 §5 "Record-level unknown keys"). Unknown keys inside the encrypted ItemPlain are authenticated in every version and are always kept. The `v3-meta.vault` fixture, which carries such keys at version 3, can therefore no longer be produced by upgrading; its regenerator is historical; the app upgrades on the next password unlock; the CLI never upgrades on its own: a command on an older file leaves its version alone and prints "upgrade available (to 3): run `vault upgrade`", and `vault upgrade` does it (spec aligned to code 2026-11-27, bug hunt N2). A device still on an older build then sees `UnsupportedVersion(3)` until it is updated (release note). Touch-ID-only sessions on a v2 file keep the v1.1 binding until a password unlock (L-02 window, unchanged).

**Version 4** (2026-11-30) changes the manifest entry shape (§4) and adds the header key `key_epoch` (§2). A plain save keeps the file's version; `upgrade_format` moves a file to 4 with the same contract as for 3 (non-password slots dropped, Touch ID re-enrolled; from below 3 the unauthenticated unknown keys are dropped as before; from 3 nothing is dropped beyond the slots and a header key named `key_epoch`, since version 3 already binds every plaintext key); the app upgrades on the next password unlock and the CLI through `vault upgrade`; a device on an older build then sees `UnsupportedVersion(4)` until it is updated (release note). A rotation of a vault below version 4 (`rotate_vault_key`, `change_password_and_rotate`, `replace_attachment_refs_and_rotate`) first moves the vault to the current version (5 since 2026-12-19; it was 4) with everything `upgrade_format` applies and then counts the rotation, as one all-or-nothing step with one header stamp and no extra Argon2 run: the result is the current version at `key_epoch` 1, or nothing changed (security review of format 4, 2026-11-30: otherwise a stale pre-rotation copy that was merely UPGRADED later, as the app does on the next password unlock, beat the rotated header and brought the old password back). Residuals: a rotation performed by an older build at version 3 is at epoch 0 when that vault later upgrades; since 2026-12-21 an upgrade stamps the header at its own stamp + 1 and never the clock (02), so a stale pre-rotation copy that is merely upgraded later no longer wins, but one that makes a real slot change after the rotation (a Touch ID enrolment, a password change) still does, last writer at equal epochs (release note: once every device runs this build, replace the vault key once more).

**Version 5** (2026-12-19; `docs/format-5-design.md`, whose §3 to §6 and §8, as amended by its section "Revision 4 — as built", are the rules until they are written out here, in 02, 03 §5 and 05) changes the encrypted ItemPlain only: every value a field holds and every history entry carries an id (`Field.rev` required, `Field.prior` optional, `HistoryEntry.rev` required, `ItemPlain.removed_history_ids` optional); the legacy `removed_history` stays readable and nothing new is written to it. Header, key slots, manifest, record hashes and attachments are unchanged, with 5 in every AAD. A plain save keeps the file's version, and a file below 5 keeps its payload shape (no id) and its merge rules; `upgrade_format` moves a file to 5 with the same contract as for 4 (non-password slots dropped, Touch ID re-enrolled; what a file below 3 or 4 loses on the way is unchanged) and gives every existing value and entry a DERIVED id, so that two devices upgrading independently agree, restamping nothing; an unlock never upgrades. A vault at 4 keeps its version through a key rotation; one below 4 lands on 5 (above). Two copies below 5 merge by the rules of their versions, frozen; as soon as either copy is at 5 the format 5 rules apply and the result is at 5. The exception is `StaleKeyEpoch` (§7): a merge is refused when the two versions differ and the copy at the newer one carries the lesser `key_epoch`, or both carry an equal `key_epoch` under different vault keys (2026-12-21). The copy at the older version then upgrades first. The upgrade stamps the header at its own `slots_modified_at` + 1, or 1 when it was never stamped, and never at the clock (02). The app upgrades at a password unlock, and also at Change Password (with or without key replacement), Re-calibrate and Rotate Key when the session is below 5 (a Mac that has used only Touch ID since updating), with the password typed there, before the operation itself in the same background step (one save; a key replacement saves the upgrade first, as `rotate_key` saves a dirty vault before re-sealing), followed by what its upgrade at an unlock does (this Mac's Touch ID setup removed, the upgrade said with the operation's own message); a failed save discards both, as at an unlock. The reason: a header at an older version loses to any version 5 header whatever it holds (the version ranks first in the header rule, 03 §5), so a password change, re-calibration or rotation made at 4 would be undone by another device's plain upgrade (security review W3, 2026-12-22). Every version 5 read brings each item to a normal form, which clamps and drops without refusing:

- `replaced_at`, `prior` stamps and `removed_at` are clamped to their item's or field's stamp;
- an entry under a marker of its item is dropped, as is a derived entry whose value's field-form id is marked (the rule of 2026-12-19);
- the lists are put in order and cut (§4).

A device on an older build sees `UnsupportedVersion(5)` until it is updated (release note). Fixtures: `v5-basic.vault` (created at 5: a one-pair `prior`, a history entry, an attachment reference and a removal marker), `v5-history.vault` (filled at 4, upgraded, written at 5: derived and random ids, a `prior`, two `removed_history_ids`, a legacy `removed_history` stamp, an entry without `field_id`, an item in the trash, a stripped shell) and `v5-meta.vault` (unknown keys at all eight sites of `v4-meta.vault`); the version 4 regenerators are historical.

Fixtures at 5 that carry what an older past leaves in a version 5 file (2026-12-22; made with `upgrade_format` by `tests/fixtures_v5_provenance.rs`, frozen: their tests in `tests/fixtures_v5.rs` read nothing below 5):

- `v5-from-v1-basic.vault`: the three items of `v1-basic` with derived ids only, no `created_at`, no per-attribute stamp, a legacy `kind` key each; header stamped 1 (the source never was).
- `v5-from-v1-attach.vault`: two attachment references; the source's blobs, byte for byte, in `v5-from-v1-attach.vault.attachments/`.
- `v5-from-v1-icon.vault`: a symbol icon with a colour, a logo icon, an item without one; no per-attribute stamp.
- `v5-from-v2-trash-legacy.vault`: two legacy tombstones (emptied, `deleted_at == modified_at`, in the trash) and a live item.
- `v5-from-v2-field-icon.vault`: a field icon, a field without one, and the former `"icon": null` read as none.
- `v5-from-v3-meta.vault`: the unknown keys of `v3-meta` at its seven sites, bound at 5.
- `v5-from-v4-basic.vault`: a login with TOTP and a note, at key epoch 0 (`key_epoch` absent).
- `v5-from-v4-epoch.vault`: `key_epoch` 2.
- `v5-from-v4-meta.vault`: the unknown keys of `v4-meta` without its opaque slot, which the upgrade dropped.
- `v5-twin-base.vault`: one vault filled at 4 (a password set four times and a PIN twice, one record deleted at 4, a removed field, an attachment reference, an item in the trash) upgraded once: derived history ids, a legacy `removed_history` stamp, a `removed_fields` marker.
- `v5-twin-a.vault`: the same version 4 bytes upgraded by a second device, then at 5 the password changed, an older record deleted by id (two `removed_history_ids`), an item added whose password changed once (a random history id).
- `v5-twin-b.vault`: the same bytes upgraded by a third device, then at 5 the password changed to another value later than A's, the note edited, an item moved to the trash.

Every `FORMAT_VERSION` keeps its fixtures under `tests/fixtures/` forever, and a test opens every fixture in that directory with the current reader. `v1-forward.vault` carries an opaque slot, an unknown item kind, an unknown field kind, and unknown keys at every level. `v1-icon.vault` carries a symbol icon with a colour, a logo icon without one, and an icon-less item. `v1-meta.vault` carries one item with `created_at` and a section heading followed by two text fields, and one item with no `created_at` key. `v2-field-icon.vault` carries one item with a field whose `icon` is "key", a field without the key and a field with `"icon": null`. `v2-meta.vault` carries one item with all four per-attribute stamps at distinct values and one item without any of them (the pre-stamp shape). `v2-trash-legacy.vault` carries pre-2026-11-03 tombstones: emptied lists and `deleted_at == modified_at`, which still count as trashed (02 "Recently Deleted").

## 10. Non-goals of the format

- No compression (compressing before AEAD leaks length patterns and buys little at this size)
- No per-item keys (one HKDF-derived item key; per-item AAD gives the isolation we need)
- No "encrypted-but-searchable" indexes; search is in memory on the unlocked vault
