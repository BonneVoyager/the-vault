---
name: pins-v5-codec-decisions
description: 2026-12-22 package 2 of 12 of the removal of formats 1-4 — tests/pins_v5_codec.rs byte pins on all 15 v5 fixtures, how plaintext is reached without src hooks, what the pins can and cannot see, sensitivity results
metadata:
  type: project
---

Package 2 of 12 (removal of formats 1-4, see [[upgraded-v5-fixtures-decisions]]): ONE test
file `crates/vault-core/tests/pins_v5_codec.rs`, no src change, no test hook needed.

**Plaintext access without src hooks:** integration tests can use the crate's normal
dependencies (argon2, chacha20poly1305, hkdf, sha2, uuid v5, ciborium, zeroize). The test
derives the KEK with Argon2id from the header kdf, unwraps the password slot under the
spec slot AAD built by hand, HKDFs item/manifest keys, decrypts every record under the
hand-built 01 §4 AADs. `Rev` has no public byte accessor: its `Hash` impl writes the 16
bytes into a collecting `Hasher` (`Sink`), last 16 bytes = rev (probe-checked).

**Golden table:** per fixture header hash, record plaintext hashes (file order), manifest
plaintext hash, dump hash, `reencoded` exceptions (empty for all 15). `PINS_PRINT=1 ...
print_the_table -- --nocapture` regenerates; while set, literals are not compared. Beware
`cargo test -q` prints a "." line into captured stdout (stray `.` when pasting).

**Facts measured 2026-12-22 (keep):**
- Every stored record of every v5 fixture re-encodes byte for byte (decode incl. normalise
  then `encode_item_plain_for(5)`); `VaultFile::parse(b).to_bytes() == b` for all 15.
- A no-edit save keeps prefix+header bytes, length, record order/ids/stamps/extras, every
  plaintext; only nonces, ct, and manifest record_hash change. No header stamp moves.
- **Read-time normalisation is the identity on all 15 fixtures** (switching `normalize`
  off passes every fixture pin). Covered only by the scramble test (reverse lists, repeat
  first entry/marker, inject entry under a marker and one removed by a legacy stamp):
  8 payloads changed, 2 marker + 4 legacy injections. NOT covered by any fixture: clamps,
  caps (except as a flip that changes normal data), the field-form marker RULE of
  2026-12-19 (an injected field-form marker would itself survive, no byte round trip).
- Removing the encoder's newest-first ordering at 5 is invisible here (decoder already
  orders); `tests/v5_codec.rs` catches it (2 failures).
- Simulated deletion of the below-5 encoder branch (`ids = true`) passes all pins: good.
- Aggregate of the 17 fixture file hashes (shasum of the sorted per-file hash list, glob
  order v5-*.vault then attachments/*): 70a2f683a3e3136a26bca7772f79d83295aa28f6fb266e9c97244065dd8899ab.

**API the pins call (later packages adapt calls, not literals):** `format::{slot_aad,
item_aad, manifest_aad, manifest_record_digest, record_hash, decode_item_plain,
encode_item_plain_for, decode_manifest_for, encode_manifest_entries}`, `Header::{from_bytes,
to_bytes, digest}` (digest returns Option), `VaultFile::{parse, to_bytes}`, all with
version arguments that may vanish when formats 1-4 go.
