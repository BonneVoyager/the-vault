# 01 — Vault file format & cryptography

File extension: `.vault`. Since 2026-10-30 a vault is a macOS package directory `<name>.vault/` (03 §1) whose `vault.bin` is the file described here; attachments (v1.1) live in `<name>.vault/attachments/` and backups in `<name>.vault/backups/`.

All integers big-endian. All CBOR is canonical (RFC 8949 §4.2.1) so byte-equality means content-equality.

## 1. Layout

```
offset  size   field
0       4      magic              b"RVLT"
4       2      format_version     u16, exactly 5 (§1 below, §9)
6       4      header_len         u32
10      N      header             CBOR map (plaintext)
10+N    *      body               CBOR array of Record (to EOF)
```

**Versions read (2026-12-23, owner decision of 2026-12-22: "I want to leave just format 5, the 1-4 needs to be gone" and "App will just say previous version is not supported").** This build reads format 5 only (`MIN_FORMAT_VERSION = FORMAT_VERSION = 5`); the range the prefix may name is exactly {5}. A file whose prefix says 1 to 4 is refused at parse as `UnsupportedVersion(v)` with the version the file claims, right after the magic and the 10-byte prefix (a file shorter than the prefix is `Truncated`, a wrong magic `BadMagic`, first) and before the header length is used, any header or record is read, or any key is derived; so is 0 (it never existed) and anything above 5. The label is two unauthenticated bytes, so a refusal states only what the file claims, never that the file really is a vault of that version. The last build that reads formats 1 to 4 is commit `bc31ec9`; a vault at 1 to 4 must be opened once with that build, which upgrades it to 5 (§9), before this build can read it. What the layers above do with a refused file is in 03 §3 (an older main file is never overwritten, not even as damage) and 05 §2.2.

Parsers reject: wrong magic, a `format_version` other than 5 (`UnsupportedVersion(v)` as above; 0 is `UnsupportedVersion(0)`), `header_len` beyond EOF, trailing bytes after the body array, an empty body or a manifest that is not the last record (`Malformed`). (spec aligned to code 2026-11-19) Two map keys are the same key when their canonical encodings are equal, and such a pair is `Malformed` in every map that keeps unknown keys (security review 2026-11-28 L-26: the check used to compare keys as written, so two spellings of one key passed the parser and were then written as a duplicate this build's own parser rejects). An unknown key or value a reader preserves must also read back, after the writer emits it, as something the writer emits identically; a map holding one that does not (for example a bignum tag over an indefinite-length byte string, which re-reads as a plain integer) is `Malformed` at parse, in every map, plaintext or decrypted, and the message names no entry. An accepted file therefore always re-parses after this build writes it. **Parse bounds** (security review 2026-11-28 L-28 and the review of its fix, 2026-11-29): before any part of a file is decoded into a value tree, and before any key is used, an allocation-free walk over the CBOR heads rejects as `Malformed`: a header longer than 1 MiB (`MAX_HEADER_LEN`; the largest real header, 200 enclave slots, is about 29 KiB; a `header_len` past EOF stays `Truncated`); a header map or body array of indefinite length (every build writes them definite; indefinite containers further in still parse); a body array that declares more than `body_len / 64` records (`MIN_RECORD_LEN`: the smallest record that can authenticate, an empty vault's manifest record, is 65 bytes); unknown entries of one plaintext map that together exceed 64 KiB as encoded, 4 096 CBOR items or a nesting of 16 (arrays, maps and tags each count; an entry is exempt only when its key is a known name of that map and its value holds no array or map, so a ciphertext of any size passes); and unknown entries of the whole file that together exceed 1 048 576 CBOR items. A known key of a map that appears a second time in that map (header, `kdf`, a slot, an item record, the manifest record) is `Malformed` at that entry, before its value is read (bug hunt 2026-11-30 F1: known keys were not counted and repeats were not noticed, so a record repeating `"t": 0` twenty million times was decoded whole, about 1.6 GB and 2.8 s for a 57 MiB file, before the duplicate check refused it). In a record only `ct` is exempt from the unknown-entry caps at any size: an entry under `t`, `id`, `modified_at` or `nonce` longer than this build writes it counts as an unknown entry of that record (a 57 MiB manifest-record `id` used to be accepted at 242 MiB). A header holds at most 256 key slots of all kinds together, opaque ones included (`MAX_SLOTS`; more is `Malformed`, and no call adds a slot past 256: `try_add_enclave_slot` returns an error there, while the older `add_enclave_slot` has no error channel and panics). **Header margin**: over the header map, its `kdf` map and every element of `slots`, the bytes of entries with an unknown key, of known keys whose value holds an array or map, of known keys longer than the longest this build writes for them, and of `slots` elements that are not maps may total at most `MAX_HEADER_LEN − 64 KiB` (983 040 bytes); more is `Malformed`. Everything else a header can hold is known keys at known sizes, at most 40 442 bytes with 256 slots (asserted at compile time to fit the 64 KiB reserve), so the longest header that parses is 1 023 482 bytes and no call or sequence of calls (the first-save stamp, a rotation, slot adds, a password change, a merge adoption) can turn a header that parses into one this build refuses, whoever wrote it. The pre-scan also charges up front the byte a canonical rewrite adds to an indefinite-length array or map of 256 or more elements. The header is then decoded as one item and the body one record at a time. Decrypted maps (ItemPlain, fields) are not capped, since they are authenticated and a cap would let a newer build's larger item lock this build out of the vault. A hostile 57 MiB file that used to cost 2 to 6 s and 2 to 5 GiB at parse is now refused at once; the worst structurally valid 64 MiB files parse in 1.1 to 1.4 s at about 110 MiB (minimal records plus unknown entries at the file cap; re-measured 2026-11-30, correcting "about 1 s at under 100 MiB"). These bounds are part of the forward-compatibility contract of §9: a future writer whose header or unknown entries exceed them is not preserved by this build but refused as `Malformed`.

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
  "slots_modified_at": u64     optional (v1.1); unix millis of the last change to slots or kdf; SET AT CREATION too (so every new vault has a digest-bound header, §4); merge takes the newer header (03 §5). A writer that saves a header without `slots_modified_at` stamps it with 1 and its own device id on that save (security review 2026-11-26 L-02): 1 is the smallest stamp, so the save loses every header merge against a real slot change, and the manifest binds the header (§4) from the first save on; the in-memory header stays unstamped until re-unlocked. A header at 5 can still lack it (no build of this repository writes one; the committed `v5-unstamped.vault` is such a file): a merge never adopts a peer header without it, and a session opened through a key slot over it cannot save until the password is verified (03 §2)
  "slots_device_id": bytes(16)  optional (v1.1); device that made that change; merge tie-break (03 §5)
  "key_epoch":   u64           optional (owner decision 2026-11-30); how many times the vault key has been replaced; absent reads as 0 and writers omit it while it is 0; every rotation (`rotate_vault_key`, `change_password_and_rotate`, `replace_attachment_refs_and_rotate`, 02) adds 1, saturating; an explicit `"key_epoch": 0` is `Malformed` (absence is the only spelling of 0); ranked in the header merge first, the version being equal on both sides (03 §5), so the header of an honest device that has not yet seen a rotation loses to the rotated one whatever its stamp. It is a count authenticated only by its own file's key, not a causal order and not revocation: someone holding the old password and an old file can re-seal that file with any epoch and stamp (a device adopts it only if a user unlocks that file with the old password, and a device still on the old key adopts it silently), and a stale device that itself rotates twice, or once with a later stamp, wins too. A `LockedVault`'s epoch is unauthenticated until unlock and must not be acted on. It is a known key for the parse bounds of §1.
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

AAD for unwrapping any slot: `magic || format_version || vault_id || slot.id || slot.kind`. The header's slots and `format_version` are therefore one unit: a slot wrapped for one version does not unwrap under another. Tampering with KDF params does not break unwrap (they're not in AAD by design — otherwise you can't rotate them); it just makes derivation produce the wrong KEK and the tag fails. Tampering with `vault_id` fails every slot. Once a file carries `slots_modified_at`, the KDF params and slots are additionally bound through the manifest's `header_digest` (§4), so tampering with them is detected via the manifest on the `unlock_with_key` path (`Tampered(Manifest)`); on the password path an in-range KDF edit still surfaces as `WrongPassword` because the slot unwrap fails before the manifest is reached; an out-of-range edit is `Malformed` at parse (range above). (spec aligned to code 2026-11-19)

A conflicted copy that is opened with the master password (03 §6) can hand the session its key and header the same way the vault file can, when its header wins the merge (03 §5). A copy opened that way proves only that someone who knew this password once wrapped its key. So since 2026-12-22 (owner decision on review W-b) a plain unlock never changes the vault key because of a copy: it leaves such a copy in place and offers it (03 §6 "Key offers"), and the key is taken only at an explicit step in which the user enters the master password for that purpose. vault-sync then reports `KeyChangedByConflictCopy`, so the app removes this Mac's Touch ID setup and tells the user, who enables Touch ID again (format 5 package 5, review W-b, 2026-12-21; from then until 2026-12-22 the unlock itself took the key).

Multiple `password` slots are allowed in the format but v1 UI exposes one.

Slot ids must be unique within a header; a duplicate is `Malformed`. A password whose slot unwraps to a key that is not this vault's key is a tamper error, not `WrongPassword`: the slot opens, so the password is right, and the first record in id order then fails under that key, `Tampered(Item(id))`; a vault with no items reports `Tampered(Manifest)` (spec aligned to code 2026-12-05, bug hunt 2026-12-05 L1, owner decision; this said `WrongPassword`; building such a slot needs the password's KEK). A rotation's swap set must name every attachment reference exactly once (`ResealRefused`, I-35). A slot whose `kind` is unknown to the reader is kept as an **opaque slot**: `id` and `kind` are read, every other entry is preserved verbatim and re-emitted in the original position, the slot is skipped at unlock, may be removed by id, and is dropped by `rotate_vault_key` like an `enclave` slot. Kind strings match exactly (case and whitespace sensitive). `NoUsableSlot` is still decided from the file as it is on disk.

## 3. Keys

```
vault_key   32 bytes, random (OsRng) at creation. Never derived, never exported.
item_key    = HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/item/v1")
manifest_key= HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/manifest/v1")
attach_key  = HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/attachment/v1")   (v1.1)
local_state_tag = HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/local-state/v1")   (owner decision 2026-11-30, security review 2026-11-28 L-39; 32 bytes; never written to the vault file)
local_state_mac_key = HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/local-state-mac/v1")   (owner decision 2026-12-04, security review 2026-12-04 I-28 / M-03; 32 bytes; never stored)
```

`local_state_tag` is not a key: it is a value only a holder of the vault key can compute, which an application stores beside its own per-vault state on this device (never in the vault file, never in the sync folder) and compares for equality, so that a different file carrying the same plaintext `vault_id` cannot be taken for this vault. It reveals nothing usable about `vault_key` (HKDF is one-way) and changes when the vault key is rotated. It needs no format version.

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
  "history":     [HistoryEntry]    optional; the last ten `password` or `pin` values of each field, ranked by (`replaced_at`, `rev`), with entries of a removed field or without `field_id` sharing one group of ten; newest first; one entry per `rev`; `replaced_at` ≤ the item's `modified_at`
  "removed_history": [u64]         optional; a legacy list from before format 5 that is only read, merged, restored and purged, never added to: `replaced_at` stamps of history entries the user deleted (never the value), cap 10 newest, purged with item tombstones; it removes only an entry whose derived `rev` it names (design §3)
  "removed_history_ids": [{ "rev": bytes(16), "removed_at": u64 }]   (optional; deletion markers by entry id, one per `rev`, newest first, `removed_at` ≤ the item's `modified_at`; capped only during a merge, at max(256, 10 × (password and PIN fields + 1)), and only for markers neither side still holds; purged with item tombstones; design §4 and Revision 4)
  "removed_fields": [{ "id": bytes(16), "removed_at": u64 }]   (optional; field removal tombstones, newest first, cap 64, written only when non-empty, purged with item tombstones; 03 §5)
}

Field = {
  "id":          bytes(16)      required (2026-10-31); the field's stable identity, random v4; derived for a field an older file held without one (§9); a duplicate id within an item is `Malformed`
  "name":        tstr           a label, NOT unique within an item and may be empty (2026-10-31; was "unique within item" before field ids); e.g. "Username", "Password", "totp", "url", "notes", or user-defined
  "kind":        "text" | "password" | "pin" | "totp" | "url" | "notes" | "email" | "date" | "month_year" | "section"   ("pin" added 2026-11-15, new enum string, no bump: a masked secret like "password" that is expected to be short, any characters; sensitive; set_field writes history and merge keeps the conflict loser exactly as for "password"; older readers keep it as an unknown masked kind. "number" removed 2026-10-30; an old "number" reads as an unknown kind and is preserved. "section" added 2026-10-31, new enum string, no bump: a visual heading; name is the heading text, value is empty and ignored (core stores it as given); never sensitive; skipped by CSV export and search; set_field on it writes no history; merges by id and stamp like any field; older readers keep it as an unknown kind)
  "value":       tstr           for "totp": full otpauth:// URI
  "modified_at": u64            unix millis
  "section":     tstr | null    optional grouping label
  "icon":        tstr           (2026-11-07, optional, no version bump; app-interpreted symbol name, any identifier of the bundled Lucide catalog since 2026-11-16 (was the 40 `icon::SYMBOLS` only), e.g. "KeyRound"; the fixture's "key" is deliberately a name the app does not know; core validates the type only, a non-string non-null value is Malformed; writers omit the key when there is no icon, readers treat missing, null or "" as none; part of the field, so it merges with the field by id and stamp (03 §5) and a change to it alone restamps the field like a name or value change; older readers keep it as an unknown key)
  "rev":         bytes(16)      required: the id of the field's current VALUE; random v4 for a value written at 5, derived (UUIDv5) for a value that existed before an older file was upgraded (§9); never shown, logged or exported
  "prior":       [[bytes(16), u64]]   optional: (rev, stamp) of the values this one descends from or has beaten, one pair per rev, never its own, newest first, at most 32, stamps ≤ the field's `modified_at`
}

HistoryEntry = { "value": tstr, "replaced_at": u64, "field_id": bytes(16) (optional; the field the value belonged to), "rev": bytes(16) (required: the id of the value it preserves, the entry's identity) }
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

`vault-core` exposes `attachment::seal(vault_id, ref, reader, writer) -> (ref, bytes_written)` (consumes the ref: one ref, one seal; a retry needs a new ref so nonces are never reused) and `attachment::open(vault_id, &ref, reader, writer)` streaming helpers (bytes in, bytes out; no I/O). Every write path validates a ref (size ≤ cap, nonce count = chunk count) so an unreadable ref can never be written. Fixture: `v5-from-v1-attach.vault` carries one item with two attachment references (an empty file, a 3-chunk file) plus their blobs under `tests/fixtures/v5-from-v1-attach.vault.attachments/` (§9).

Unknown `kind` strings on items and fields are not errors: the reader keeps the original string (`kind_raw`) and the writer re-emits it. Apps treat a field of unknown kind as sensitive (masked) because a newer version may have added a secret kind.

Field `modified_at` is the merge unit (see `03-sync.md`). An item's top-level `modified_at` must equal `max(field.modified_at, deleted_at, metadata change)`; parsers do not enforce this but merge relies on it, so the writer must maintain it.

### ManifestRecord

```
{
  "t":      "manifest"
  "nonce":  bytes(24)
  "ct":     bytes     XChaCha20-Poly1305( CBOR([ [id, modified_at, record_hash(, extras_digest)], ... ] sorted by id) )
}
```

`ct` = XChaCha20-Poly1305(CBOR([[id, modified_at, record_hash] | [id, modified_at, record_hash, extras_digest], ...] sorted by id)). AAD = `vault_id || item_count_be32 || format_version_be16 || header_digest(32) || record_digest(32)` (86 bytes). Encrypted with `manifest_key`.

**What the manifest binds** (security review 2026-11-26 I-04 and owner decision 2026-11-27: the whole header and the unknown keys; security review 2026-11-28 M-06 and owner decision 2026-11-30: the bytes of every record). `header_digest` is SHA-256 of the canonical re-encoding of the whole parsed header map (every known key, `created_at` included, `key_epoch` included, every slot in header order, opaque slots verbatim, every unknown key); for a canonical file this equals the bytes at offsets 10..10+header_len. `record_digest` is `extras_digest` of the ManifestRecord's own unknown keys. `extras_digest(m)` = SHA-256 of the canonical CBOR of the map of unknown keys (`a0` when empty). Every entry binds the bytes of its record: `record_hash = SHA-256(nonce || ct)` of that ItemRecord, 32 bytes, over the bytes as stored; an entry has a fourth element, `extras_digest` of its ItemRecord's plaintext unknown keys, iff that record has any (absence means none). On unlock, after every record has authenticated under the item key (a failure there is `Tampered(Item(id))`) and the `(id, modified_at)` pairs match, a record whose `record_hash` differs from its entry is `Tampered(Manifest)`; then a record whose unknown keys do not match its entry (digest present/absent or different) is `Tampered(Item(id))`, first in id order; an entry of any other shape is `Malformed`. All record hashes are compared before any `extras_digest`, so a whole record swapped for another authentic one of the same pair is `Tampered(Manifest)` even when the two differ only in record-level keys, while editing those keys in place stays `Tampered(Item(id))`. The prefix (`magic`, `format_version`) and the record order are not digested: the version is in every AAD and records are compared as a sorted set. Every plaintext byte of the file is thereby bound except the encoding form and the record order, both content-neutral. Tamper map: `created_at`, any header key, kdf, slots, stamp, manifest-record key → `Tampered(Manifest)`; item-record unknown key → `Tampered(Item(id))`. Since every AAD binds the version, a relabelled file would open nothing on either path; a label this build does not read is refused at parse before that (§1). Why the hash: the pair `(id, modified_at)` alone identified a record, and two devices that each merged a different version of the other's file both stamped `max + 1` with different content, so either record could replace the other in a saved file without the key (the M-01 splice again). With the hash in the entry a record can only be replaced by itself. The merge restamp of 03 §5 stays: convergence still needs it. This also closes the three-device pair reuse of bug hunt 2026-11-27 N7, the same-millisecond case and the `u64::MAX` saturation case.

Because the manifest is sealed under a key derived from `vault_key`, only a device holding the vault key can produce a header that verifies: a stripped, re-stamped, replaced or spliced header fails the manifest tag on every unlock path, including `unlock_with_key`. This is what makes the header merge in `03` §5 safe against a file-writing attacker. The merge never adopts a header that lacks the stamp, since no manifest vouches for it as a change (03 §5, L-02).

On unlock, the decrypted manifest must match the `(id, modified_at)` pairs of the item records exactly. Mismatch → `VaultError::Tampered(TamperKind::Manifest)`. The ids of the manifest's entries must also be strictly increasing: an id listed twice, which only a holder of the vault key can seal, is `Malformed`, checked after the pair and record-hash comparison; record order in the body stays free (security review 2026-12-04, found by the pinned duplicate-id tests: such a manifest used to open, and someone without the key could then reorder the two records to choose which version of the item a device read; a reader tightening, no format change, since every writer of ours emits ids in increasing order). This catches an attacker dropping items, duplicating items, or rolling an item back to an older ciphertext they captured earlier.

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
}
pub enum TamperKind { Header, Item(Uuid), Manifest, ItemCount }   // Header and ItemCount are reserved: never produced
```

Some write calls refuse with `Malformed` (format 5). Their fixed texts hold at most the item id, never a value id or a value, and nothing is changed:

- an `insert` of an id the vault already holds;
- a history deletion of an entry that is its field's current value;
- an unknown history entry.

`WrongPassword` and `Tampered(Header)` are indistinguishable at the crypto level (both are AEAD tag failures on slots). Report `WrongPassword` when at least one password slot exists and all fail, and the header parsed cleanly; report `NoUsableSlot` when there is no password slot at all (for example a file written by a newer version whose slot kinds this version does not know); structural damage (including a short or garbled header) is `Malformed`, and `Tampered(Header)` is never produced; a change of item count is caught by the manifest and reported as `Tampered(Manifest)`, so `TamperKind::ItemCount` is never produced either. (spec aligned to code 2026-11-19) Do not try to be cleverer than that. A `Malformed` text quotes at most 64 characters of a value read from the file (the 64 count the debug form, its opening quote included), debug-escaped and followed by `…`; a duplicate key inside a decrypted map is reported without the key (security review 2026-11-28 I-17: a 2.1 MB file used to give a 5.2 MB error string).

## 8. Test vectors

Committed vectors (format 5; the phase 1 vectors were at format 1 and were replaced on 2026-12-23):

- `tests/fixtures/v5-basic.vault`: password `correct horse battery staple`, created with fixed KDF params `m=8192,t=1,p=1` so tests are fast; its contents are listed in §9.
- `tests/fixtures/v5-from-v1-basic.vault`: same password, 3 items (a login with totp, a note, a card).
- A test that regenerates a fixture from a fixed seed and asserts byte-equality is **not** required (random nonces), but a test that parses, unlocks, and asserts the item contents is.

## 9. Versioning

`FORMAT_VERSION` bumps only on incompatible layout changes. Adding optional CBOR map keys is **not** a bump; readers ignore unknown keys, writers preserve unknown keys they read (store them as `Vec<(Value, Value)>` extras on each struct, except `HistoryEntry`, `FieldTombstone` and `AttachmentTombstone`, which have no extras and drop unknown keys). (spec aligned to code 2026-11-19) A merge preserves an ItemRecord's plaintext unknown keys by the rule in 03 §5 "Record-level unknown keys": they travel with the item winner. This is how v1.1 adds attachments without a bump. New enum strings (slot kind, item kind, field kind) are also **not** a bump: readers preserve them as described in §2 and §4.

**Version 5 is the only format.** `FORMAT_VERSION` and `MIN_FORMAT_VERSION` are both 5 (new vaults have been written as 5 since 2026-12-19; 1 to 4 are no longer read since 2026-12-23). Format 5 (`docs/format-5-design.md`, whose §3 to §6 and §8, as amended by its section "Revision 4 — as built", are the rules until they are written out here, in 02, 03 §5 and 05) differs from the layout of §1 to §4 in the encrypted ItemPlain only: every value a field holds and every history entry carries an id (`Field.rev` required, `Field.prior` optional, `HistoryEntry.rev` required, `ItemPlain.removed_history_ids` optional); the legacy `removed_history` stays readable and nothing new is written to it. Header, key slots, manifest, record hashes and attachments are as in §2 to §4, with 5 in every AAD, digest and record hash. A plain save keeps the file's version. Every read brings each item to a normal form, which clamps and drops without refusing:

- `replaced_at`, `prior` stamps and `removed_at` are clamped to their item's or field's stamp;
- an entry under a marker of its item is dropped, as is a derived entry whose value's field-form id is marked (the rule of 2026-12-19);
- the lists are put in order and cut (§4).

**What a label other than 5 gets.** A file whose prefix says 1 to 4, 0 or anything above 5 is refused at parse as `UnsupportedVersion(v)` (§1). Label 0 never existed and is damage: vault-sync treats such a main file like any other unreadable one (03 §3). A file labelled 1 to 4 or above 5 is never overwritten, renamed, deleted, merged or replaced by this build: vault-sync blocks saving while such a main file stands (03 §3 "An older main file"), the app shows a card instead of the password field (05 §2.2) and the CLI exits 1 with "this vault uses format version <v>, which is no longer supported (this build reads version 5)" for a label 1 to 4. A backup or a conflicted copy with such a label is unreadable and is left alone (03 §4, §6). Nothing here upgrades a file.

**What a format 5 file can still carry from an upgrade.** A file that the last build able to read an older format (commit `bc31ec9`) upgraded to 5 can hold what a vault created at 5 does not. This build reads, merges and writes all of it by the rules of format 5:

- derived value ids: `Field.rev` and `HistoryEntry.rev` computed by UUIDv5 from the value (design §6; "v" ‖ value for a field, "h" ‖ `replaced_at` ‖ value for an entry), and field ids derived from the name and ordinal (UUIDv5 over `"field:" || name || ":" || ordinal` with the item id as namespace); how they are told apart and merged is in 03 §5 "Format 5" and design §6;
- the legacy `removed_history` stamp list (§4): read, merged, restored and purged, applied only to an entry whose derived id it names, never added to;
- `removed_history_ids` markers, by entry id (§4; design §4);
- per-attribute stamps that are unset, read as the item's `modified_at` and pinned before the item stamp moves (§4; 03 §5 "Format 5");
- legacy tombstones with emptied lists and `deleted_at == modified_at`, which still count as trashed (02 "Recently Deleted");
- a header without `slots_modified_at` and `slots_device_id` (§2): a merge never adopts such a peer header, and a session opened through a key slot cannot save until the password is verified (03 §2, `SaveBlocked::PasswordUnlockRequired`);
- `key_epoch` and its rules between two format 5 files (§2; 03 §5 "Key epoch"): a higher epoch is adopted with its key whatever the stamps, equal epochs under different keys fall to the later header stamp, an unstamped peer header is never adopted.

**Formats 1 to 4.** Removed on 2026-12-23 (owner decision of 2026-12-22: "We don't need to support old format nor keep legacy code"). Commit `bc31ec9` is the last build that reads and upgrades them; their rules are in this file's git history at that commit (`git show bc31ec9:specs/01-vault-format.md`). A vault at 1 to 4 must be opened once with that build before this one can read it.

**Fixtures.** Every fixture under `tests/fixtures/` is at format 5, and a test opens every fixture in that directory with the current reader. The 17 files `v1-*` to `v4-*` were deleted on 2026-12-23. `v5-basic.vault` (created at 5: a one-pair `prior`, a history entry, an attachment reference and a removal marker), `v5-history.vault` (filled at 4, upgraded, written at 5: derived and random ids, a `prior`, two `removed_history_ids`, a legacy `removed_history` stamp, an entry without `field_id`, an item in the trash, a stripped shell) and `v5-meta.vault` (unknown keys at eight sites of the header, the records and the encrypted payload, bound by the manifest; a field with unknown keys and an unknown kind also carries `rev` and `prior`) are described in `tests/fixtures.rs`. All except `v5-basic` and `v5-unstamped` were produced by the old upgrade from a file at 1 to 4 and **cannot be regenerated by this build**; this holds in particular for the `v5-from-*` and `v5-twin-*` files, whose names below refer to the `v1-*` to `v4-*` sources they came from (frozen: their tests in `tests/fixtures_v5.rs` read nothing below 5):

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
- `v5-rich.vault`, `v5-fleet.vault`: the bases of the in-crate format 5 tests, upgraded from builds at 4 on 2026-12-22 (derived ids only): a password set four times with a legacy `removed_history` stamp, an item in the trash and a stripped shell; and three items with fixed ids for the fleet tests.
- `v5-unstamped.vault` (2026-12-23): the items of `v5-basic` and an `enclave` slot under a header WITHOUT `slots_modified_at` / `slots_device_id`, written by a key holder (no build writes it: every save stamps the header). The reader accepts it, the manifest binds the header whole (§4), the first save stamps it 1, and `vault-sync` refuses to save a session opened through its enclave slot until the password is verified (03 §2).

## 10. Non-goals of the format

- No compression (compressing before AEAD leaks length patterns and buys little at this size)
- No per-item keys (one HKDF-derived item key; per-item AAD gives the isolation we need)
- No "encrypted-but-searchable" indexes; search is in memory on the unlocked vault
