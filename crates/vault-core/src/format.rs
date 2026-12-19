//! Bytes <-> structs for the `.vault` file (`01-vault-format.md` §1, §2, §4) and the AAD
//! layouts for every AEAD call in the format.
//!
//! # Canonical CBOR
//!
//! Every map this module writes goes through [`canonicalize`], which recursively sorts map
//! entries by plain bytewise lexicographic order of the *encoded* key (RFC 8949 §4.2.1; this is
//! not the older RFC 7049 length-first rule).
//! `ciborium` already emits definite lengths and shortest-form integers, and preserves `Value::Map`
//! entry order, so sorting the `Value` tree before encoding is sufficient. Parsers reject maps
//! with duplicate keys, where two keys are the same key when their canonical encodings are
//! equal. Unknown keys are kept as `extras` and are re-emitted (sorted in with the known
//! keys) on write; an unknown key or value that would not read back, after that write, as
//! something written identically again is `Malformed` as well (a bignum tag over an
//! indefinite-length byte string is the known case). Together the two rules make whatever
//! this parser accepts a file its own writer turns into one it accepts, and that output a
//! fixpoint. That is the structural layer ([`VaultFile`]); an unlock of a file below
//! version 3 then drops the plaintext unknown keys nothing authenticates, and the opaque
//! slots of a never-stamped header (`vault.rs`, unlock step 6).
//!
//! # Bounds before decoding
//!
//! Parsing uses no key, so what a file can make it allocate is bounded first, by a walk over
//! the CBOR heads that allocates nothing (`scan`): [`MAX_HEADER_LEN`], [`MIN_RECORD_LEN`],
//! definite-length header map and body array, and for the unknown entries of every plaintext
//! map [`MAX_UNKNOWN_BYTES`], [`MAX_UNKNOWN_ITEMS`], [`MAX_UNKNOWN_DEPTH`] and
//! [`MAX_UNKNOWN_ITEMS_PER_FILE`]. The body is decoded one record at a time. Decrypted
//! payloads are authenticated and are not capped.
//!
//! The header's bounds ([`MAX_SLOTS`], [`MAX_HEADER_FOREIGN_BYTES`] and the caps above)
//! are chosen so that no call or sequence of calls on an open vault turns a header that
//! parsed into one this build refuses. The one call outside that promise is
//! [`UnlockedVault::header_extras_mut`](crate::UnlockedVault::header_extras_mut): it
//! gives direct access to the unknown header entries, bypasses every bound, and is for
//! tests and tools only.
//!
//! # Forward compatibility (01 §9)
//!
//! Besides unknown keys, unknown *enum strings* are tolerated so an older build can open a file
//! a newer one wrote: an unknown `slot.kind` becomes an [`OpaqueSlot`] (preserved, never used),
//! an unknown `field.kind` becomes `FieldKind::Other` with the original string in `kind_raw`.
//! Wrong CBOR types, missing required keys and bad lengths remain `Malformed`.
//!
//! `ItemPlain.kind` (item categories) was removed on 2026-10-30 without a version bump. The
//! reader does not look for it, so an old file's `kind` entry is an ordinary unknown key that
//! lands in `Item::extras` and is re-emitted verbatim; the writer never adds one.
//!
//! # Format version 2 (field identity, FI-1)
//!
//! Fields carry a required `id` (`bytes(16)`); a version 1 file's fields get deterministic
//! derived ids on read ([`Field::derived_id`]) and explicit ones on the next save. The
//! version in the prefix is otherwise unchanged by a save (see [`FORMAT_VERSION`]).
//!
//! # Format version 3 (every plaintext byte is authenticated, I-04)
//!
//! Nothing in the CBOR shapes changes. What changes is what the manifest vouches for
//! ([`PLAINTEXT_BINDING_VERSION`]): the `header_digest` in the manifest AAD covers the
//! **whole** header map (`vault_id`, `created_at`, `kdf`, `slots`, the stamp keys and every
//! unknown key) instead of only `kdf`/`slots`/stamp, the manifest AAD also carries a digest
//! of the manifest record's own unknown plaintext keys, and each manifest entry carries a
//! digest of its item record's unknown plaintext keys (`[id, modified_at, digest]`; the
//! digest is omitted for a record without unknown keys, so the manifest does not grow).
//! See [`Header::digest`], [`manifest_aad`], [`ManifestEntry`] and [`extras_digest`].
//!
//! # Format version 4 (every manifest entry binds its record's bytes, M-06)
//!
//! One shape changes: a manifest entry carries `record_hash = SHA-256(nonce || ct)` of its
//! item record as its third element ([`RECORD_HASH_VERSION`], [`record_hash`]); the digest
//! of the record's unknown plaintext keys, when there are any, moves to a fourth. Everything
//! version 3 binds is bound the same way. See [`ManifestEntry`] for why the three-element
//! entries of versions 3 and 4 cannot be taken for one another.
//!
//! # Format version 5 (every value and history entry has an id)
//!
//! Only the encrypted item payload changes ([`VALUE_ID_VERSION`],
//! `docs/format-5-design.md` §3): a field carries `rev` and may carry `prior`, a history
//! entry carries `rev`, an item may carry `removed_history_ids`. Every plaintext shape is
//! the version 4 one, and the version number 5 is in every AAD as for each earlier bump.
//! The payload of a file below 5 is written without any of the three
//! ([`encode_item_plain_for`]).

use std::collections::{BTreeSet, HashMap};
use std::fmt::{self, Write as _};

use ciborium::Value;
use secrecy::{ExposeSecret, SecretString};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use crate::attachment::validate_ref;
use crate::crypto::{KEY_LEN, NONCE_LEN, TAG_LEN, WRAPPED_KEY_LEN};
use crate::error::VaultError;
use crate::item::{
    AttachmentRef, AttachmentTombstone, Extras, Field, FieldKind, FieldTombstone, HistoryEntry,
    HistoryTombstone, Item, ItemIcon, Millis, Rev,
};
use crate::kdf::KdfParams;

/// Lowest format version this build reads. Version 0 never existed and is rejected.
///
/// Version 1 files differ from version 2 only inside the item payload: fields carry no
/// `id`, so the reader derives one per field ([`Field::derived_id`]); see
/// [`decode_item_plain`].
pub const MIN_FORMAT_VERSION: u16 = 1;

/// File magic.
pub const MAGIC: [u8; 4] = *b"RVLT";
/// The format version this build creates new vaults at and the newest it reads.
///
/// **Version 2 (FI-1, 2026-10-31):** every field carries a stable `id` (`bytes(16)`,
/// required) and items may carry `removed_fields` tombstones; history entries may carry a
/// `field_id`. The writer emits all three shapes regardless of the file's version, so a
/// version 1 file saved by this build is still version 1 (older builds keep the new keys as
/// extras) and only gains ids on disk; it is **not** silently relabelled as a newer version,
/// because the prefix version is bound into every slot AAD (01 §2) and re-wrapping an
/// `enclave` slot needs a KEK the core does not hold.
///
/// **Version 3 (security review 2026-11-26 I-04, 2026-11-27):** every plaintext byte of the
/// file is authenticated, see [`PLAINTEXT_BINDING_VERSION`]. Nothing in the CBOR shapes
/// changes, so a version 1 or 2 file reads exactly as before and a plain save keeps its
/// version (and its weaker, version-dependent binding). New vaults start at version 3;
/// [`UnlockedVault::upgrade_format`](crate::UnlockedVault::upgrade_format) moves an
/// older file up explicitly (the app runs it on the next password unlock, 01 §9).
///
/// **Version 4 (security review 2026-11-28 M-06, 2026-11-30):** every manifest entry also
/// carries a hash of its record's stored bytes, see [`RECORD_HASH_VERSION`]. A version 1, 2
/// or 3 file reads exactly as before and a plain save keeps its version and its entry
/// shape. New vaults started at version 4 until 2026-12-19.
///
/// **Version 5 (`docs/format-5-design.md`, 2026-12-19):** every value a field holds and
/// every history entry carries an id of its own, see [`VALUE_ID_VERSION`]. The change is
/// inside the encrypted item payload only; header, slots, manifest and records keep their
/// version 4 shapes, with 5 in every AAD. A version 1 to 4 file reads exactly as before, a
/// plain save keeps its version, its payload shape and its merge rules, and
/// `upgrade_format` moves it up (ids of existing data are derived, nothing is restamped).
/// New vaults start at version 5. A build from before this version refuses such a file
/// with `UnsupportedVersion(5)`.
pub const FORMAT_VERSION: u16 = 5;
/// From this format version on, every plaintext byte of the file is bound into an AEAD tag
/// (security review 2026-11-26 I-04):
///
/// - the manifest AAD carries [`Header::digest`] over the **whole** canonical header map
///   (`vault_id`, `created_at`, `kdf` with its unknown keys, every slot, the stamp keys and
///   every unknown header key), unconditionally (no longer only for a stamped header);
/// - the manifest AAD also carries [`extras_digest`] of the manifest record's own unknown
///   plaintext keys;
/// - every manifest entry carries [`extras_digest`] of its item record's unknown plaintext
///   keys when the record has any ([`ManifestEntry::extras_digest`]).
///
/// Below this version the v1.1 rules apply: the header digest covers only `kdf`, `slots`
/// and the stamp keys, and only when the header is stamped; record-level unknown keys are
/// unauthenticated. `magic` and `format_version` stay outside the digest: the version is
/// already in every AAD and the magic is fixed.
pub const PLAINTEXT_BINDING_VERSION: u16 = 3;
/// From this format version on, every manifest entry carries [`record_hash`] of its item
/// record (01 §4 "Version 4"; security review 2026-11-28 M-06), so the manifest vouches for
/// the record's stored bytes and not only for its `(id, modified_at)` pair: a record can be
/// replaced only by itself. Below this version the pair alone identifies a record, and two
/// devices that each merged a different version of the other's file both save `max + 1`
/// with different content, either of which opens in place of the other.
pub const RECORD_HASH_VERSION: u16 = 4;
/// From this format version on the header carries `key_epoch` (01 §2), the number of times
/// the vault key has been replaced; see [`Header::key_epoch`]. Below it the key does not
/// exist: a header key of that name is an unknown key like any other and is never
/// interpreted.
pub const KEY_EPOCH_VERSION: u16 = 4;
/// The format version from which every field value and every history entry carries an id
/// of its own (`rev`, `prior`, `removed_history_ids`; `docs/format-5-design.md` §3).
///
/// Named apart from [`FORMAT_VERSION`] (equal to it since 2026-12-19) because it is a
/// gate, not "the newest": a vault below it is still read, written and merged by the
/// format 4 rules, with no id anywhere, and every `>= VALUE_ID_VERSION` in this crate
/// chooses between those rules and the rules of the design. A later bump moves
/// `FORMAT_VERSION` and leaves this where it is.
pub const VALUE_ID_VERSION: u16 = 5;
/// `magic(4) || format_version(2) || header_len(4)`.
pub const PREFIX_LEN: usize = 10;
/// The only KDF algorithm the format knows.
pub const KDF_ALG_ARGON2ID: &str = "argon2id";

type Nonce = [u8; NONCE_LEN];

// ---------------------------------------------------------------------------------------------
// AAD layouts
// ---------------------------------------------------------------------------------------------

/// AAD for wrapping/unwrapping a key slot (01 §2):
///
/// ```text
/// magic(4) || format_version_be16(2) || vault_id(16) || slot.id(16) || slot.kind as UTF-8 (no terminator)
/// ```
///
/// `format_version` is the version read from (or about to be written to) the file prefix, as a
/// `u16` big-endian — the spec writes it without a width, so the prefix width is used (the
/// stricter, prefix-matching reading). KDF params are deliberately not bound (they must be
/// rotatable). `kind` is the exact on-disk string; this crate never wraps or unwraps under a
/// [`SlotKind::Other`] kind (such slots are opaque, see [`OpaqueSlot`]).
pub fn slot_aad(format_version: u16, vault_id: Uuid, slot_id: Uuid, kind: &SlotKind) -> Vec<u8> {
    let mut aad = Vec::with_capacity(4 + 2 + 16 + 16 + 8);
    aad.extend_from_slice(&MAGIC);
    aad.extend_from_slice(&format_version.to_be_bytes());
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad.extend_from_slice(kind.as_str().as_bytes());
    aad
}

/// AAD for an item record (01 §4):
///
/// ```text
/// vault_id(16) || item.id(16) || modified_at_be64(8) || format_version_be16(2)
/// ```
///
/// `format_version` is the version from the file prefix.
pub fn item_aad(
    format_version: u16,
    vault_id: Uuid,
    item_id: Uuid,
    modified_at: Millis,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 16 + 8 + 2);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(item_id.as_bytes());
    aad.extend_from_slice(&modified_at.to_be_bytes());
    aad.extend_from_slice(&format_version.to_be_bytes());
    aad
}

/// AAD for the manifest record (01 §4):
///
/// ```text
/// vault_id(16) || item_count_be32(4) || format_version_be16(2) [|| header_digest(32) [|| manifest_record_digest(32)]]
/// ```
///
/// `format_version` is the version from the file prefix; `item_count` is the number of
/// `ItemRecord`s in the body (tombstones included). `header_digest` is [`Header::digest`]:
/// from version 3 on ([`PLAINTEXT_BINDING_VERSION`]) always present, over the whole header;
/// under versions 1 and 2 present only for a stamped header, over `kdf`/`slots`/stamp (v1.1).
/// `record_digest` is [`manifest_record_digest`]: from version 3 on always present, the
/// [`extras_digest`] of the manifest record's own unknown plaintext keys (the digest of an
/// empty map when it has none, so the AAD of versions 3 and 4 has a fixed length of 86
/// bytes, the same layout under both with the version in it); never
/// present below version 3, where the AAD is 22 or 54 bytes. The AAD is not stored, so the
/// fixed-size form costs nothing. Callers pass what the version-aware helpers return and
/// never decide the version rule themselves.
pub fn manifest_aad(
    format_version: u16,
    vault_id: Uuid,
    item_count: u32,
    header_digest: Option<&[u8; DIGEST_LEN]>,
    record_digest: Option<&[u8; DIGEST_LEN]>,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 4 + 2 + 2 * DIGEST_LEN);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(&item_count.to_be_bytes());
    aad.extend_from_slice(&format_version.to_be_bytes());
    if let Some(d) = header_digest {
        aad.extend_from_slice(d);
    }
    if let Some(d) = record_digest {
        aad.extend_from_slice(d);
    }
    aad
}

/// Length of every digest in the format (SHA-256): [`Header::digest`], [`extras_digest`].
pub const DIGEST_LEN: usize = 32;
/// Length of [`Header::digest`]; the same as [`DIGEST_LEN`] (older name, kept).
pub const HEADER_DIGEST_LEN: usize = DIGEST_LEN;

/// SHA-256 of the canonical CBOR encoding of `extras` as a map (`0xa0`, the empty map, when
/// there are none). The binding of a record's unknown plaintext keys under version 3
/// ([`PLAINTEXT_BINDING_VERSION`]): a manifest entry carries it for its item record
/// ([`ManifestEntry::extras_digest`]) and the manifest AAD carries it for the manifest record
/// ([`manifest_record_digest`]). Keys and values are hashed as this build's writer emits
/// them (canonical re-encoding of the preserved entries, so entry order never matters).
pub fn extras_digest(extras: &Extras) -> [u8; DIGEST_LEN] {
    let map = canonicalize(Value::Map(extras.clone()));
    Sha256::digest(encode(&map)).into()
}

/// The digest a manifest entry carries for an item record's unknown plaintext keys: `Some`
/// only from [`PLAINTEXT_BINDING_VERSION`] on **and** when the record has such keys; a
/// record without them has no such element (absence means "none", so the manifest does not
/// grow for ordinary items). Always `None` below version 3 (such entries are two elements).
pub fn item_record_digest(format_version: u16, extras: &Extras) -> Option<[u8; DIGEST_LEN]> {
    has_item_record_digest(format_version, extras).then(|| extras_digest(extras))
}

/// Whether [`item_record_digest`] is `Some`: the one statement of when a manifest entry
/// carries the element, read by the writer and by [`FileLen`], which needs to know that
/// the 32 bytes are there without hashing anything.
fn has_item_record_digest(format_version: u16, extras: &Extras) -> bool {
    format_version >= PLAINTEXT_BINDING_VERSION && !extras.is_empty()
}

/// Whether [`record_hash`] is `Some` (see [`has_item_record_digest`]).
fn has_record_hash(format_version: u16) -> bool {
    format_version >= RECORD_HASH_VERSION
}

/// The digest the manifest AAD carries for the manifest record's own unknown plaintext keys:
/// `Some` under [`PLAINTEXT_BINDING_VERSION`] whether or not there are any (the digest of the
/// empty map otherwise, keeping the AAD fixed-size), `None` below.
pub fn manifest_record_digest(format_version: u16, extras: &Extras) -> Option<[u8; DIGEST_LEN]> {
    (format_version >= PLAINTEXT_BINDING_VERSION).then(|| extras_digest(extras))
}

/// `record_hash` of an item record (01 §4 "Version 4"): `SHA-256(nonce || ct)` over the
/// bytes as stored, the 24-byte nonce followed by the ciphertext with its tag. `Some` from
/// [`RECORD_HASH_VERSION`] on, `None` below (such entries carry no hash). The writer puts it
/// into the record's manifest entry and every unlock path recomputes it from the record it
/// read. Both inputs are public (they are in the file), so the comparison is an ordinary
/// one; the secret-dependent check stays the AEAD tag of the manifest that carries it.
pub fn record_hash(
    format_version: u16,
    nonce: &[u8; NONCE_LEN],
    ct: &[u8],
) -> Option<[u8; DIGEST_LEN]> {
    has_record_hash(format_version).then(|| {
        let mut hasher = Sha256::new();
        hasher.update(nonce);
        hasher.update(ct);
        hasher.finalize().into()
    })
}

/// AAD for chunk `index` of an attachment blob (01 §4 "Attachments (v1.1)"):
///
/// ```text
/// vault_id(16) || ref.id(16) || index_be32(4) || chunk_count_be32(4) || attachment_version_be16(2)
/// ```
///
/// 42 bytes. `attachment_version` is [`crate::attachment::ATTACHMENT_VERSION`] (the blob
/// layout version), deliberately **not** the vault file's `format_version`: blobs are
/// immutable and must keep opening after a file format bump. `seal`/`open` always pass the
/// constant; the parameter exists so tests can build a foreign-version AAD. `chunk_count` is
/// `ref.chunk_nonces.len()`. Binding both the position and the total count is what makes
/// swapped, reordered, truncated and extended blobs fail their tag.
pub fn attachment_chunk_aad(
    attachment_version: u16,
    vault_id: Uuid,
    attachment_id: Uuid,
    index: u32,
    chunk_count: u32,
) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + 16 + 4 + 4 + 2);
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(attachment_id.as_bytes());
    aad.extend_from_slice(&index.to_be_bytes());
    aad.extend_from_slice(&chunk_count.to_be_bytes());
    aad.extend_from_slice(&attachment_version.to_be_bytes());
    aad
}

// ---------------------------------------------------------------------------------------------
// CBOR helpers
// ---------------------------------------------------------------------------------------------

fn malformed(msg: impl Into<String>) -> VaultError {
    VaultError::Malformed(msg.into())
}

/// Longest rendering of a value taken from the file that a `Malformed` message carries, in
/// characters (security review 2026-11-28 I-17). An error text is shown, logged and copied
/// by callers; without a bound its length was the attacker's choice (megabytes for a map
/// key that is itself a large CBOR value).
const MAX_QUOTED_CHARS: usize = 64;

/// A `fmt::Write` sink that keeps the first [`MAX_QUOTED_CHARS`] characters and then stops
/// the formatter, so a huge value is never rendered in full just to be cut afterwards.
struct BoundedText {
    out: String,
    left: usize,
    cut: bool,
}

impl fmt::Write for BoundedText {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if self.left == 0 {
                self.cut = true;
                return Err(fmt::Error);
            }
            self.out.push(c);
            self.left -= 1;
        }
        Ok(())
    }
}

/// `args` rendered, cut after [`MAX_QUOTED_CHARS`] characters with a trailing `…` when
/// longer. Every value read from the file that goes into an error message goes through here
/// (or through [`quoted`]); fixed text, lengths and ids do not need it.
fn bounded(args: fmt::Arguments<'_>) -> String {
    let mut w = BoundedText {
        out: String::new(),
        left: MAX_QUOTED_CHARS,
        cut: false,
    };
    // An `Err` here is our own "stop": the sink never fails otherwise.
    let _ = w.write_fmt(args);
    if w.cut {
        w.out.push('\u{2026}');
    }
    w.out
}

/// The `Debug` rendering of a **plaintext** value from the file, for an error message:
/// debug-escaped (no raw control character survives) and bounded by [`bounded`]. Never call
/// this on anything decrypted: a `Malformed` text must not carry payload bytes, see
/// [`MapReader::sealed`].
fn quoted(value: &dyn fmt::Debug) -> String {
    bounded(format_args!("{value:?}"))
}

/// Upper-bound estimate of the encoded size of `value`, so `encode` can allocate once and never
/// leave stale plaintext fragments behind in reallocated buffers.
fn estimate_len(value: &Value) -> usize {
    const HEAD: usize = 9; // worst-case major-type header
    match value {
        Value::Bytes(b) => HEAD + b.len(),
        Value::Text(t) => HEAD + t.len(),
        Value::Array(a) => HEAD + a.iter().map(estimate_len).sum::<usize>(),
        Value::Map(m) => {
            HEAD + m
                .iter()
                .map(|(k, v)| estimate_len(k) + estimate_len(v))
                .sum::<usize>()
        }
        Value::Tag(_, inner) => HEAD + estimate_len(inner),
        _ => HEAD,
    }
}

/// Encode a `Value` to bytes. Infallible for in-memory output. The output buffer is sized up
/// front from [`estimate_len`] so it is written exactly once.
pub(crate) fn encode(value: &Value) -> Vec<u8> {
    let mut out = Vec::with_capacity(estimate_len(value));
    ciborium::into_writer(value, &mut out).expect("CBOR encoding into a Vec cannot fail");
    out
}

/// Bytes of the head of a CBOR item whose argument is `argument`: an unsigned integer's
/// value, a string's length in bytes, an array's or map's element count (RFC 8949 §3). The
/// shortest form, which canonical CBOR requires (§4.2.1) and [`encode`] writes: the
/// argument sits in the initial byte below 24 and in 1, 2, 4 or 8 bytes after it otherwise.
pub(crate) const fn head_len(argument: u64) -> usize {
    match argument {
        0..24 => 1,
        24..0x100 => 2,
        0x100..0x1_0000 => 3,
        0x1_0000..0x1_0000_0000 => 5,
        _ => 9,
    }
}

/// [`head_len`] of a length or count held as a `usize`.
const fn head_len_of(len: usize) -> usize {
    // Lossless: `usize` is at most 64 bits on every target Rust supports.
    head_len(len as u64)
}

/// Decode exactly one CBOR item from `bytes`; trailing bytes are `Malformed`.
pub(crate) fn decode_exact(bytes: &[u8], what: &str) -> Result<Value, VaultError> {
    let mut reader: &[u8] = bytes;
    let value: Value = ciborium::from_reader(&mut reader).map_err(|e| {
        malformed(format!(
            "{what}: invalid CBOR: {}",
            bounded(format_args!("{e}"))
        ))
    })?;
    if !reader.is_empty() {
        return Err(malformed(format!(
            "{what}: {} trailing bytes after CBOR item",
            reader.len()
        )));
    }
    Ok(value)
}

/// Canonical key order: bytewise lexicographic order of the encoded key (RFC 8949 §4.2.1).
/// Because the CBOR head byte encodes major type and (short) length, text keys shorter than 24
/// bytes still sort before longer ones, but this is *not* the RFC 7049 length-first rule.
fn canonical_sort_key(key: &Value) -> Vec<u8> {
    encode(key)
}

/// Recursively sort every map so that encoding yields canonical CBOR.
pub(crate) fn canonicalize(value: Value) -> Value {
    match value {
        Value::Map(entries) => {
            let mut entries: Vec<(Value, Value)> = entries
                .into_iter()
                .map(|(k, v)| (canonicalize(k), canonicalize(v)))
                .collect();
            entries.sort_by_cached_key(|(k, _)| canonical_sort_key(k));
            Value::Map(entries)
        }
        Value::Array(items) => Value::Array(items.into_iter().map(canonicalize).collect()),
        Value::Tag(tag, inner) => Value::Tag(tag, Box::new(canonicalize(*inner))),
        other => other,
    }
}

/// True if every map in `value` is in canonical key order with no duplicate keys.
pub fn is_canonical(value: &Value) -> bool {
    match value {
        Value::Map(entries) => {
            let keys: Vec<_> = entries.iter().map(|(k, _)| canonical_sort_key(k)).collect();
            keys.windows(2).all(|w| w[0] < w[1])
                && entries
                    .iter()
                    .all(|(k, v)| is_canonical(k) && is_canonical(v))
        }
        Value::Array(items) => items.iter().all(is_canonical),
        Value::Tag(_, inner) => is_canonical(inner),
        _ => true,
    }
}

fn text(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn bytes(b: &[u8]) -> Value {
    Value::Bytes(b.to_vec())
}

/// Build a map from known entries plus extras. Extras whose key collides with a known key are
/// dropped so a map can never contain duplicate keys.
fn build_map(known: Vec<(&str, Value)>, extras: &Extras) -> Value {
    build_map_reserving(known, &[], extras)
}

/// [`build_map`] that also drops extras named like one of `reserved`: known keys this call
/// happens not to write. A key the reader always interprets (a format 5 `prior`) must never
/// be written from an unknown entry of that name, which an item read below
/// [`VALUE_ID_VERSION`] may still carry.
fn build_map_reserving(known: Vec<(&str, Value)>, reserved: &[&str], extras: &Extras) -> Value {
    // Known values (which may be plaintext field values) are moved, never cloned.
    let mut known_keys: Vec<&str> = known.iter().map(|(k, _)| *k).collect();
    known_keys.extend_from_slice(reserved);
    let mut entries: Vec<(Value, Value)> = known.into_iter().map(|(k, v)| (text(k), v)).collect();
    for (k, v) in extras {
        let collides = matches!(k, Value::Text(s) if known_keys.contains(&s.as_str()));
        if !collides {
            entries.push((k.clone(), v.clone()));
        }
    }
    Value::Map(entries)
}

/// The bytes the writer emits for map key `key`: the encoding of its canonical form. Two
/// keys are the same key exactly when these bytes are equal. Only a key that is itself a
/// container can differ from its plain encoding (a map key whose own entries are in another
/// order), so scalars skip the clone.
fn written_key_bytes(key: &Value) -> Vec<u8> {
    match key {
        Value::Map(_) | Value::Array(_) | Value::Tag(..) => encode(&canonicalize(key.clone())),
        scalar => encode(scalar),
    }
}

/// True when `entries`, written by this build and read back, would be written identically
/// again: `encode(canonicalize(decode(w))) == w` for `w = encode(canonicalize(entries))`.
///
/// `ciborium` does not always hand back the value it was given. A bignum tag (2 or 3) over
/// an *indefinite-length* byte string decodes to `Tag(2, Bytes)`, but the definite-length
/// bytes the writer emits for that decode to an `Integer` (or, past 64 bits, to a bignum
/// without its leading zeros, or to an error). A preserved value of that kind changes
/// under our own save: a key can collide with another key, and under version 3 the digest
/// taken over it no longer matches the file. The test is the round trip itself, not a list
/// of known spellings, so it holds for whatever else the decoder may normalise.
fn survives_rewrite(entries: &[(Value, Value)]) -> bool {
    // The entries may be payload (a decrypted map): the two encodings are wiped; the
    // `Value` trees cannot be, as everywhere else in this module.
    let written = Zeroizing::new(encode(&canonicalize(Value::Map(entries.to_vec()))));
    let mut reader: &[u8] = &written;
    match ciborium::from_reader::<Value, _>(&mut reader) {
        Ok(reread) => {
            reader.is_empty() && *Zeroizing::new(encode(&canonicalize(reread))) == *written
        }
        Err(_) => false,
    }
}

/// Pulls known keys out of a decoded map and hands back the rest as extras.
struct MapReader {
    ctx: &'static str,
    entries: Vec<(Value, Value)>,
}

impl MapReader {
    /// A map from the **plaintext** part of the file (header, `kdf`, slot, record).
    ///
    /// Duplicate keys are `Malformed`, and "duplicate" is decided on the keys **as the
    /// writer would emit them** ([`written_key_bytes`]), not as the file spelled them
    /// (security review 2026-11-28 L-26). Unknown keys are preserved and every map is
    /// canonicalised on write, so two keys that differ only in the entry order of a map
    /// inside the key (`{a:1,b:2}` and `{b:2,a:1}`) would otherwise pass here, be kept as
    /// two extras and be written as the same key twice: a file this very parser refuses.
    /// Comparing the written form makes "accepted here" imply "what we write from it is
    /// accepted here", for every format version.
    fn new(ctx: &'static str, value: Value) -> Result<Self, VaultError> {
        Self::read(ctx, value, true)
    }

    /// A map from a **decrypted** payload (`ItemPlain` and everything inside it). Same
    /// duplicate rule as [`MapReader::new`], but the offending key is not put in the message:
    /// it is payload content, and an error text must never carry any (the stricter reading
    /// of "never log secrets"; a key is normally a name, but nothing here can know that).
    fn sealed(ctx: &'static str, value: Value) -> Result<Self, VaultError> {
        Self::read(ctx, value, false)
    }

    fn read(ctx: &'static str, value: Value, name_key: bool) -> Result<Self, VaultError> {
        let Value::Map(entries) = value else {
            return Err(malformed(format!("{ctx}: expected a map")));
        };
        let mut seen = BTreeSet::new();
        for (k, _) in &entries {
            if !seen.insert(written_key_bytes(k)) {
                return Err(malformed(if name_key {
                    format!("{ctx}: duplicate map key {}", quoted(k))
                } else {
                    format!("{ctx}: duplicate map key")
                }));
            }
        }
        Ok(Self { ctx, entries })
    }

    fn take(&mut self, key: &str) -> Option<Value> {
        let idx = self
            .entries
            .iter()
            .position(|(k, _)| matches!(k, Value::Text(s) if s == key))?;
        Some(self.entries.remove(idx).1)
    }

    fn required(&mut self, key: &str) -> Result<Value, VaultError> {
        self.take(key)
            .ok_or_else(|| malformed(format!("{}: missing key {key:?}", self.ctx)))
    }

    /// The entries no known key claimed: the unknown keys this build preserves (01 §9).
    ///
    /// They are kept as decoded and written back canonically, so they must come through
    /// one write-and-reread unchanged ([`survives_rewrite`]); a map with an unknown key or
    /// value that does not is `Malformed` (security review 2026-11-28, L-26 follow-up).
    /// Rejected rather than normalised: under version 3 the manifest vouches for these
    /// entries, and verifying a digest over a form the file does not carry would turn a
    /// spelling this build cannot write back into a silent rewrite or a misleading
    /// `Tampered`. Together with the canonical duplicate check in `read` this is what
    /// makes "accepted" imply "our own output is accepted, and is a fixpoint": the keys a
    /// re-read sees are byte for byte the keys compared here. The message names no entry,
    /// since in a decrypted map they are payload. Costs nothing for a map without
    /// unknown keys, which is every map this project writes.
    fn finish(mut self) -> Result<Extras, VaultError> {
        if !self.entries.is_empty() && !survives_rewrite(&self.entries) {
            return Err(malformed(format!(
                "{}: an unknown key or value does not read back as written",
                self.ctx
            )));
        }
        // The vector was sized for every entry of the map; what is kept (per record, per
        // slot, per field) should not hold on to that room. For no unknown keys this
        // frees the buffer outright.
        self.entries.shrink_to_fit();
        Ok(self.entries)
    }
}

fn as_text(v: Value, what: &str) -> Result<String, VaultError> {
    match v {
        Value::Text(s) => Ok(s),
        _ => Err(malformed(format!("{what}: expected text"))),
    }
}

fn as_bool(v: Value, what: &str) -> Result<bool, VaultError> {
    match v {
        Value::Bool(b) => Ok(b),
        _ => Err(malformed(format!("{what}: expected bool"))),
    }
}

fn as_u64(v: Value, what: &str) -> Result<u64, VaultError> {
    match v {
        Value::Integer(i) => {
            u64::try_from(i).map_err(|_| malformed(format!("{what}: out of u64 range")))
        }
        _ => Err(malformed(format!("{what}: expected unsigned integer"))),
    }
}

fn as_u32(v: Value, what: &str) -> Result<u32, VaultError> {
    match v {
        Value::Integer(i) => {
            u32::try_from(i).map_err(|_| malformed(format!("{what}: out of u32 range")))
        }
        _ => Err(malformed(format!("{what}: expected unsigned integer"))),
    }
}

fn as_bytes(v: Value, what: &str) -> Result<Vec<u8>, VaultError> {
    match v {
        Value::Bytes(b) => Ok(b),
        _ => Err(malformed(format!("{what}: expected bytes"))),
    }
}

fn as_array(v: Value, what: &str) -> Result<Vec<Value>, VaultError> {
    match v {
        Value::Array(a) => Ok(a),
        _ => Err(malformed(format!("{what}: expected array"))),
    }
}

fn as_fixed<const N: usize>(v: Value, what: &str) -> Result<[u8; N], VaultError> {
    let b = as_bytes(v, what)?;
    <[u8; N]>::try_from(b.as_slice())
        .map_err(|_| malformed(format!("{what}: expected {N} bytes, got {}", b.len())))
}

fn as_uuid(v: Value, what: &str) -> Result<Uuid, VaultError> {
    Ok(Uuid::from_bytes(as_fixed::<16>(v, what)?))
}

/// A format 5 value id: exactly 16 bytes. The error names the length found and never a
/// byte: a [`Rev`] can be a hash of a secret value. The decoded buffer is wiped (the
/// `Value` it came from is not; the limitation stated on [`decode_item_plain`]).
fn as_rev(v: Value, what: &str) -> Result<Rev, VaultError> {
    let mut b = as_bytes(v, what)?;
    let rev = <[u8; 16]>::try_from(b.as_slice())
        .map(Rev::from_bytes)
        .map_err(|_| malformed(format!("{what}: expected 16 bytes, got {}", b.len())));
    b.zeroize();
    rev
}

/// `items` newest first by `key`, which starts `(stamp, rev)`: the order every format 5
/// list is written in (`history`, `prior`, `removed_history_ids`). The key covers the whole
/// content of an element, so the order is a function of what the list holds and never of
/// the order memory holds it in.
fn newest_first<'a, T, K: Ord>(items: &'a [T], key: impl Fn(&'a T) -> K) -> Vec<&'a T> {
    let mut sorted: Vec<&T> = items.iter().collect();
    sorted.sort_by_key(|item| std::cmp::Reverse(key(item)));
    sorted
}

/// What a format 5 history is ordered by, greatest first: `(replaced_at, rev)`, then the
/// rest of the entry, so that two entries of one stamp and one `rev` (a damaged file; one
/// `rev` names one entry) still have one order. Two entries equal in all four are the same
/// entry. The value is compared as plain bytes, in memory only; nothing is printed.
pub(crate) fn history_order_key(h: &HistoryEntry) -> (Millis, Option<&Rev>, Option<Uuid>, &str) {
    let value: &str = h.value.expose_secret();
    (h.replaced_at, h.rev.as_ref(), h.field_id, value)
}

/// Like `as_fixed::<32>` for key material: the intermediate `Vec` is wiped and the result
/// lands straight in a `Zeroizing` array (the decoded `Value` it came from is not wiped; same
/// accepted limitation as the rest of the `ciborium::Value` path).
fn as_key(v: Value, what: &str) -> Result<Zeroizing<[u8; KEY_LEN]>, VaultError> {
    let mut b = as_bytes(v, what)?;
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    if b.len() != KEY_LEN {
        // `Vec::zeroize` also truncates, so the length (not secret) is read first.
        let got = b.len();
        b.zeroize();
        return Err(malformed(format!(
            "{what}: expected {KEY_LEN} bytes, got {got}"
        )));
    }
    key.copy_from_slice(&b);
    b.zeroize();
    Ok(key)
}

fn opt_u64(v: Option<Value>, what: &str) -> Result<Option<u64>, VaultError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => as_u64(v, what).map(Some),
    }
}

fn opt_text(v: Option<Value>, what: &str) -> Result<Option<String>, VaultError> {
    match v {
        None | Some(Value::Null) => Ok(None),
        Some(v) => as_text(v, what).map(Some),
    }
}

// ---------------------------------------------------------------------------------------------
// Bounds on the plaintext, enforced before any value tree is built
// ---------------------------------------------------------------------------------------------

/// Longest header (the CBOR map at offset 10) this build reads: 1 MiB. A longer one is
/// `Malformed` before a byte of it is decoded. The largest header this project has
/// produced is a vault with 200 enclave slots, about 29 KiB (a slot is 144 bytes); the
/// largest it *can* produce from the keys it knows is [`MAX_SLOTS`] slots, under 40 KiB.
/// Only a header carrying unknown entries or slots of an unknown kind comes near the cap.
pub const MAX_HEADER_LEN: usize = 1 << 20;
/// Most key slots a header may hold, of every kind together (`password`, `enclave`,
/// `recovery` and slots of a kind this build does not know): a header with more is
/// `Malformed`, in every format version, and no call of this crate adds a slot past it
/// (security review of format 4, second round).
///
/// Why a count and not only [`MAX_HEADER_LEN`]: slots of a known kind are small (at most
/// 149 bytes) and can survive an unlock of a file nothing authenticates. A password
/// unlock of a never-stamped file below version 3 keeps only the `password` slots it
/// verified and drops the `enclave` and `recovery` ones (security review 2026-12-04 L-52,
/// security scan 2026-12-05 finding 25); an unlock through an `enclave` or `recovery`
/// slot or with the vault key keeps every slot of a known kind, as does any unlock of a
/// stamped header or of a version 3 or 4 file. Without a
/// count, anyone able to write a never-stamped file below version 3 could fill its header
/// to the length cap with about 7,400 worthless `password` slots; the file opened with the
/// real password, and the next save (which adds the stamp), upgrade or rotation wrote a
/// header a few dozen bytes over the cap, a file this build's own parser refused. With
/// the count, what a vault opened from such a file can hold is 256 slots of a known kind
/// and nothing unknown: 38,372 bytes with every known key at its widest, however the
/// header is changed afterwards. 256 is far above any use (one password slot, one enclave
/// slot per enrolled device).
pub const MAX_SLOTS: usize = 256;
/// Room every header keeps for the keys this build knows: 64 KiB. Everything those keys can
/// ever take is far less ([`MAX_SLOTS`] slots of a known kind and every other known key at
/// its widest are 38,372 bytes; with the widest heads any map or array of a header can
/// have, 40,442), so the room is never used up.
pub const HEADER_KNOWN_RESERVE: usize = 64 * 1024;
/// Most bytes of a header that may be **anything other than a known key at a size this
/// build can write it at**: [`MAX_HEADER_LEN`] less [`HEADER_KNOWN_RESERVE`], 983,040
/// bytes. More is `Malformed`, in every format version (security review of format 4,
/// third round). Counted, over the header map, its `kdf` map and every element of `slots`:
///
/// - every entry whose key is not a known key of that map (the unknown entries this build
///   preserves, which for a slot of an unknown kind is its whole content but `id` and
///   whichever of `kind`, `nonce`, `wrapped_key` and `created_at` have a known size);
/// - every entry of a known key whose value holds an array or a map;
/// - every entry of a known key that is longer than the longest this build writes for
///   that key (an over-long `kind` of an unknown slot, a non-integer `key_epoch` in a file
///   below version 4, any value spelled wider than it needs to be);
/// - every element of `slots` that is not a map;
///
/// each at its length as the file spells it, plus what an indefinite-length array or map
/// inside it gains when it is written back with a definite head (one byte from 256
/// elements, three from 65,536), so that the count never grows by this build's own save.
/// Not counted: the heads of those maps and of the `slots` array, the keys `kdf` and
/// `slots`, and the entries of known keys at a known size.
///
/// Why. The other bounds limit each map; this one limits the header as a whole against
/// the length cap, so that **a header that parses can never be turned into one that does
/// not** by any call, or any sequence of calls, of this crate, whoever wrote it, with one
/// exception by name: [`UnlockedVault::header_extras_mut`](crate::UnlockedVault::header_extras_mut),
/// which hands out the unknown header entries themselves and checks nothing (tests and
/// tools only; see there). What a
/// call can add to a header is known keys only (the stamp pair, `key_epoch`, a slot of a
/// known kind up to [`MAX_SLOTS`], wider integers), and all known keys together stay
/// under the reserve; what is counted here is never added to by a call (a merge that
/// adopts a header takes the peer's counted content in place of ours, and that header
/// passed this bound when it was parsed) and never grows when it is written back. So
/// length after = counted + known <= 983,040 + 65,536 = [`MAX_HEADER_LEN`].
pub const MAX_HEADER_FOREIGN_BYTES: usize = MAX_HEADER_LEN - HEADER_KNOWN_RESERVE;
/// The most the known keys of a header can take, with every head at its widest (pinned
/// against the writer by a unit test): it must fit the reserve.
const MAX_HEADER_KNOWN_BYTES: usize = 40_442;
const _: () = assert!(MAX_HEADER_KNOWN_BYTES <= HEADER_KNOWN_RESERVE);

/// The body array may declare at most `body_len / 64` records (`body_len` counted after
/// the array head). No record that can pass its AEAD check is shorter than 65 bytes: the
/// smallest is the manifest record of an empty vault (`t`, a 24-byte `nonce`, and a `ct` of
/// the 16-byte tag plus the one-byte empty array); an item record is 77 bytes around its
/// ciphertext, which is at least the tag. So no file a build of this project wrote, and
/// none that could ever unlock, is refused. A body that declares more records than it
/// could hold is `Malformed` at the array head, before anything is allocated for them.
pub const MIN_RECORD_LEN: usize = 64;

/// Most bytes, as encoded in the file, that the unknown entries of one plaintext map
/// (header, `kdf` map, slot, record) may occupy together, keys and values: 64 KiB. An
/// entry is exempt only when its key is a known name of that map and its value holds no
/// array or map (so a ciphertext of any size is fine, and a known key given a container
/// is counted). In an opaque slot the names of a key slot's five keys are the known
/// ones; whatever else the slot carries is preserved and therefore counted.
///
/// Two rules keep the exemption from being a way around the caps (bug hunt 2026-11-30,
/// F1):
///
/// - **A known key appears at most once in its map.** The second entry under the same
///   known name is `Malformed` where the walk meets it, in every map it covers (header,
///   `kdf`, each slot, each record). The typed parser refuses such a map anyway (a
///   duplicate key), but only after the whole map was decoded: a record of twenty million
///   `"t": 0` entries passed every cap and cost gigabytes to refuse. So a map holds at
///   most as many exempt entries as it has known names (seven in the header, five
///   elsewhere).
/// - **In a record only `ct` is exempt at any size.** An entry under `t`, `id`,
///   `modified_at` or `nonce` that is longer than the longest this build writes for that
///   key is counted as an unknown entry of the record, bytes and items. Such a value is
///   either one the typed parser refuses or a wide spelling of a valid one (a `nonce` in
///   one-byte chunks), and in the manifest record `id` and `modified_at` are not read at
///   all but preserved, so megabytes under them were held and copied like any unknown
///   entry without being capped like one. In the header's maps an over-long known value
///   counts toward [`MAX_HEADER_FOREIGN_BYTES`] instead, as before.
pub const MAX_UNKNOWN_BYTES: usize = 64 * 1024;

/// Most CBOR data items (keys, values and everything nested in them; a tag and its content
/// are two) that the unknown entries of one plaintext map may hold: 4,096.
pub const MAX_UNKNOWN_ITEMS: usize = 4096;

/// Deepest nesting inside an unknown entry of a plaintext map: 16 arrays, maps or tags
/// around a scalar. (A tag is counted as a level: the stricter reading, and the decoder
/// recurses on it like on a container.)
pub const MAX_UNKNOWN_DEPTH: usize = 16;

/// Most CBOR data items that all unknown entries of all plaintext maps of one file may hold
/// together: 1,048,576. The per-map caps alone do not bound a file made of many maps (a
/// decoded item costs about 32 bytes however small it is on disk), so without this a
/// 64 MiB file of records full of one-byte unknown entries would still decode to
/// gigabytes. One million items is ten unknown scalar keys on each of 50,000 records.
pub const MAX_UNKNOWN_ITEMS_PER_FILE: usize = 1 << 20;

/// A walk over the plaintext CBOR that allocates nothing and enforces the bounds above
/// (security review 2026-11-28 L-28 and the review of the unknown-key rules).
///
/// `ciborium` builds the whole `Value` tree of whatever it is handed before any check can
/// look at it, at about 32 bytes per item for input that can be one byte per item; the
/// duplicate and round-trip checks then copy what is preserved. All of that ran before
/// any key was used. So the bytes are walked first, head by head: the header length, the
/// record count against the body length, and per map the size, item count and depth of
/// everything that is not the value of a known key. Only then is anything decoded, the
/// header as one item and the body one record at a time (so no tree ever spans more than
/// one record).
///
/// The walk decides nothing but "within bounds": every byte it passes is decoded again by
/// `ciborium` from the exact extent it found (`decode_exact` refuses trailing bytes), and
/// the typed parser has the last word on structure. Where the two could disagree the walk
/// errs towards counting: an entry is exempt from the unknown-entry caps only when its key
/// is a known name of that map **and** its value holds no array or map (and, in a record,
/// is `ct` or no longer than this build writes it); anything else is counted, whatever
/// the typed parser will make of it later.
///
/// What a known key is, here and for the typed parser. `MapReader::take` claims the entry
/// whose key decoded to `Value::Text` equal to the name, and the decoder yields
/// `Value::Text` for a text string head (major type 3) and nothing else, in any spelling:
/// any head width, or indefinite length with the chunks joined. `Scanner::short_text`
/// reads exactly those heads and joins the same chunks (the chunk rules are the
/// decoder's, see `Scanner::string`), so the walk sees a known name exactly when the
/// typed parser will; a unit test holds the two against each other for every name and
/// spelling. Any other key (a byte string of the same letters, a tag around the name,
/// a text longer than 24 bytes) is unknown to both and counted. Hence a known name the
/// walk meets twice in one map is a map the typed parser's duplicate check refuses too:
/// the walk only refuses it sooner, before anything is decoded.
///
/// Not applied to decrypted payloads (`ItemPlain` and the maps inside it). They are
/// authenticated, so only a holder of the vault key can shape them, and a cap there would
/// let a newer build's larger item lock this build out of the whole vault. The round-trip
/// rule of [`MapReader::finish`] does apply to them, because an unknown entry that changes
/// under this build's own save would make an item differ from its own file.
mod scan {
    use super::{
        KEY_EPOCH, MAX_HEADER_FOREIGN_BYTES, MAX_HEADER_LEN, MAX_SLOTS, MAX_UNKNOWN_BYTES,
        MAX_UNKNOWN_DEPTH, MAX_UNKNOWN_ITEMS, MAX_UNKNOWN_ITEMS_PER_FILE, MIN_RECORD_LEN,
        VaultError, malformed, too_many_slots,
    };

    /// The plaintext map being walked; decides which keys are known there.
    #[derive(Clone, Copy)]
    pub(super) enum Site {
        Header,
        Kdf,
        Slot,
        Record,
    }

    /// What the value of a known key is expected to be.
    #[derive(Clone, Copy)]
    enum Known {
        /// A scalar: exempt from the caps when it holds no array or map. The number is
        /// the longest entry (key and value) this build writes for the key; a longer one
        /// counts toward [`MAX_HEADER_FOREIGN_BYTES`] in the header's maps and as an
        /// unknown entry in a record.
        Scalar(usize),
        /// The `kdf` map, walked as its own site.
        Kdf,
        /// The `slots` array, each element walked as a slot.
        Slots,
    }

    impl Site {
        /// The context string, the same one the typed parser uses for this map.
        fn ctx(self) -> &'static str {
            match self {
                Site::Header => "header",
                Site::Kdf => "header.kdf",
                Site::Slot => "slot",
                Site::Record => "record",
            }
        }

        /// The known key of this map that `key` (the content of a text string) names:
        /// its place in the map's table (the bit of the repeat check in
        /// [`Scanner::map`]), its name, and what its value is. The longest value this
        /// build writes is an unsigned integer (nine bytes), a `u32` (five), or a byte or
        /// text string of `n` bytes with its head.
        fn known(self, key: &[u8]) -> Option<(usize, &'static str, Known)> {
            use Known::Scalar;
            const U64: usize = 9;
            const U32: usize = 5;
            const fn string(n: usize) -> usize {
                n + if n < 24 { 1 } else { 2 }
            }
            let table: &[(&'static str, Known)] = match self {
                // Every key `Header::to_value` can write, in every version, whether or
                // not the file at hand has it yet: a key this build adds later (the
                // stamp pair on a first save, `key_epoch` on the first rotation) must
                // cost nothing, or a header that parsed at a cap would be written back
                // as one this very walk refuses (security review of format 4, W3). The
                // walk does not know the version, so `key_epoch` is exempt below 4 too,
                // where it is an unknown key: one scalar, bounded by the header cap
                // like every known scalar.
                Site::Header => &[
                    ("kdf", Known::Kdf),
                    ("slots", Known::Slots),
                    ("vault_id", Scalar(string(16))),
                    ("created_at", Scalar(U64)),
                    ("slots_modified_at", Scalar(U64)),
                    ("slots_device_id", Scalar(string(16))),
                    (KEY_EPOCH, Scalar(U64)),
                ],
                Site::Kdf => &[
                    ("alg", Scalar(string(8))), // "argon2id"
                    ("m_cost", Scalar(U32)),
                    ("t_cost", Scalar(U32)),
                    ("p_cost", Scalar(U32)),
                    ("salt", Scalar(string(32))),
                ],
                // For an opaque slot only `id` and `kind` are interpreted; the other three
                // are named here so that a slot of a known kind costs nothing.
                Site::Slot => &[
                    ("id", Scalar(string(16))),
                    ("kind", Scalar(string(8))), // "password", "recovery"
                    ("nonce", Scalar(string(24))),
                    ("wrapped_key", Scalar(string(48))),
                    ("created_at", Scalar(U64)),
                ],
                // Only a ciphertext has no limit. The other four are the sizes of an item
                // record; the manifest record has no `id` or `modified_at` of its own, and
                // one found there is an unknown entry the typed parser preserves, exempt
                // only at the size an item record's would have.
                Site::Record => &[
                    ("t", Scalar(string(8))), // "manifest"
                    ("id", Scalar(string(16))),
                    ("modified_at", Scalar(U64)),
                    ("nonce", Scalar(string(24))),
                    ("ct", Scalar(usize::MAX)),
                ],
            };
            let index = table.iter().position(|(name, _)| name.as_bytes() == key)?;
            let (name, known) = table[index];
            let known = match known {
                Scalar(value) => Scalar(value.saturating_add(string(name.len()))),
                nested => nested,
            };
            Some((index, name, known))
        }
    }

    /// Why the walk stopped. Turned into a `Malformed` text with the map's context.
    enum Reject {
        /// Not well-formed CBOR (or cut short).
        Syntax,
        Bytes,
        Items,
        Depth,
        FileItems,
        /// The known key of this name for the second time in one map. The text is the
        /// typed parser's for a duplicate key, but with the bare name where that one has
        /// the debug form of the decoded key (`"t"`, not `Text("t")`), so a test can
        /// tell which of the two refused a file.
        Repeated(&'static str),
    }

    impl Reject {
        fn at(self, ctx: &str) -> VaultError {
            malformed(match self {
                Reject::Syntax => format!("{ctx}: invalid CBOR"),
                Reject::Bytes => {
                    format!("{ctx}: unknown entries exceed {MAX_UNKNOWN_BYTES} bytes")
                }
                Reject::Items => {
                    format!("{ctx}: unknown entries exceed {MAX_UNKNOWN_ITEMS} items")
                }
                Reject::Depth => {
                    format!("{ctx}: unknown entry nested deeper than {MAX_UNKNOWN_DEPTH}")
                }
                Reject::FileItems => format!(
                    "{ctx}: more than {MAX_UNKNOWN_ITEMS_PER_FILE} items in unknown entries"
                ),
                Reject::Repeated(name) => format!("{ctx}: duplicate map key {name:?}"),
            })
        }
    }

    enum Head {
        /// An integer, a simple value or a float: the head is the whole item.
        Scalar,
        Bytes(Option<u64>),
        Text(Option<u64>),
        Array(Option<u64>),
        Map(Option<u64>),
        Tag,
        Break,
    }

    /// Items seen in one walk, whether any of them was an array or a map, and how many
    /// bytes longer the walked data is when written back canonically than as spelled.
    #[derive(Default)]
    struct Count {
        items: usize,
        containers: bool,
        /// The only thing a canonical rewrite makes longer: an indefinite-length array or
        /// map costs two bytes of framing however many elements it has, a definite head
        /// three bytes from 256 elements and five from 65,536. Charged with the bytes, so
        /// that a byte count this walk accepts is one it accepts again after a save.
        grown: usize,
    }

    /// Bytes a definite head of `count` elements is longer than the two bytes of
    /// indefinite-length framing.
    fn definite_head_gain(count: u64) -> usize {
        match count {
            0..0x100 => 0,
            0x100..0x1_0000 => 1,
            0x1_0000..0x1_0000_0000 => 3,
            _ => 7,
        }
    }

    pub(super) struct Scanner<'a> {
        bytes: &'a [u8],
        pos: usize,
        /// Running total for [`MAX_HEADER_FOREIGN_BYTES`]; only the header's maps add to it.
        foreign: usize,
    }

    impl<'a> Scanner<'a> {
        pub(super) fn new(bytes: &'a [u8]) -> Self {
            Self {
                bytes,
                pos: 0,
                foreign: 0,
            }
        }

        pub(super) fn pos(&self) -> usize {
            self.pos
        }

        fn take(&mut self, n: u64) -> Result<&'a [u8], Reject> {
            let n = usize::try_from(n).map_err(|_| Reject::Syntax)?;
            let end = self.pos.checked_add(n).ok_or(Reject::Syntax)?;
            let taken = self.bytes.get(self.pos..end).ok_or(Reject::Syntax)?;
            self.pos = end;
            Ok(taken)
        }

        fn head(&mut self) -> Result<Head, Reject> {
            let first = self.take(1)?[0];
            let argument = match first & 0x1f {
                info @ 0..=23 => Some(u64::from(info)),
                info @ 24..=27 => {
                    let wide = self.take(1 << (info - 24))?;
                    Some(wide.iter().fold(0, |n, b| (n << 8) | u64::from(*b)))
                }
                31 => None,
                _ => return Err(Reject::Syntax),
            };
            Ok(match (first >> 5, argument) {
                // For major type 7 the argument bytes just read are the value (a simple
                // value or a float), so the item is complete either way.
                (0 | 1 | 7, Some(_)) => Head::Scalar,
                (2, len) => Head::Bytes(len),
                (3, len) => Head::Text(len),
                (4, len) => Head::Array(len),
                (5, len) => Head::Map(len),
                (6, Some(_)) => Head::Tag,
                (7, None) => Head::Break,
                _ => return Err(Reject::Syntax),
            })
        }

        /// Consume a break (`0xff`) if one is next.
        fn at_break(&mut self) -> Result<bool, Reject> {
            let next = *self.bytes.get(self.pos).ok_or(Reject::Syntax)?;
            if next == 0xff {
                self.pos += 1;
            }
            Ok(next == 0xff)
        }

        /// The body of a byte (`text == false`) or text string whose head was just read.
        /// An indefinite-length string is a run of chunks of the same type up to a break.
        /// RFC 8949 wants the chunks definite; `ciborium` also reads an indefinite chunk
        /// (as a nested run), and the walk follows the decoder, not the RFC, so that it
        /// refuses nothing the decoder reads. The content is handed to `sink` in order.
        fn string(
            &mut self,
            text: bool,
            len: Option<u64>,
            mut sink: impl FnMut(&[u8]),
        ) -> Result<(), Reject> {
            if let Some(len) = len {
                sink(self.take(len)?);
                return Ok(());
            }
            let mut open = 1usize;
            while open > 0 {
                if self.at_break()? {
                    open -= 1;
                    continue;
                }
                match (self.head()?, text) {
                    (Head::Bytes(Some(len)), false) | (Head::Text(Some(len)), true) => {
                        sink(self.take(len)?);
                    }
                    (Head::Bytes(None), false) | (Head::Text(None), true) => open += 1,
                    _ => return Err(Reject::Syntax),
                }
            }
            Ok(())
        }

        /// Walk one data item, counting it and everything in it. `depth` is how many more
        /// arrays, maps or tags may still open.
        fn item(&mut self, depth: usize, count: &mut Count) -> Result<(), Reject> {
            count.items += 1;
            if count.items > MAX_UNKNOWN_ITEMS {
                return Err(Reject::Items);
            }
            // A tag is a level, but not a container for the exemption of known scalars (a
            // bignum is a tag over a byte string).
            let (len, per_element, container) = match self.head()? {
                Head::Scalar => return Ok(()),
                Head::Bytes(len) => return self.string(false, len, |_| ()),
                Head::Text(len) => return self.string(true, len, |_| ()),
                Head::Break => return Err(Reject::Syntax),
                Head::Tag => (Some(1), 1, false),
                Head::Array(len) => (len, 1, true),
                Head::Map(len) => (len, 2, true),
            };
            count.containers |= container;
            let depth = depth.checked_sub(1).ok_or(Reject::Depth)?;
            let mut done = 0u64;
            loop {
                match len {
                    Some(len) if done == len => return Ok(()),
                    None if self.at_break()? => {
                        if container {
                            count.grown += definite_head_gain(done);
                        }
                        return Ok(());
                    }
                    _ => {}
                }
                for _ in 0..per_element {
                    self.item(depth, count)?;
                }
                done += 1;
            }
        }

        /// If the next item is a text string of at most 24 bytes, its content and length
        /// (the longest known key has 17); the cursor is then past it. Otherwise `None`,
        /// with the cursor where it was. Chunks of an indefinite-length string are joined,
        /// as the decoder joins them, so the spelling of a key does not change what it is.
        fn short_text(&mut self) -> Result<Option<([u8; 24], usize)>, Reject> {
            let start = self.pos;
            let Head::Text(len) = self.head()? else {
                self.pos = start;
                return Ok(None);
            };
            // `used` cannot overflow: every chunk lies inside the file.
            let (mut buf, mut used) = ([0u8; 24], 0usize);
            self.string(true, len, |chunk| {
                let end = used + chunk.len();
                if let Some(room) = buf.get_mut(used..end) {
                    room.copy_from_slice(chunk);
                }
                used = end;
            })?;
            if used > buf.len() {
                self.pos = start;
                return Ok(None);
            }
            Ok(Some((buf, used)))
        }

        /// Walk the map of `site` at the cursor, applying the unknown-entry caps to it and
        /// to the maps of the layout inside it. `file_items` is the running total for
        /// [`MAX_UNKNOWN_ITEMS_PER_FILE`]. Something that is not a map is counted whole as
        /// unknown data; the typed parser reports it.
        ///
        /// A known key of the site is taken once: its second entry ends the walk as
        /// `Malformed`, whatever its value (bug hunt 2026-11-30, F1). Known entries are
        /// the ones the caps do not count, so without this their number was bounded by
        /// nothing but the file, and the decoder built a tree of all of them before the
        /// typed parser's duplicate check saw the first pair.
        pub(super) fn map(&mut self, site: Site, file_items: &mut usize) -> Result<(), VaultError> {
            let here = |reject: Reject| reject.at(site.ctx());
            let start = self.pos;
            let in_header = !matches!(site, Site::Record);
            // (bytes, items) of this map's unknown entries, and the same bytes for the
            // header-wide total.
            let (mut bytes, mut items, mut foreign) = (0usize, 0usize, 0usize);
            let mut charge = |from: usize, to: usize, count: &Count| {
                bytes += to - from + count.grown;
                foreign += to - from + count.grown;
                items += count.items;
                match (bytes > MAX_UNKNOWN_BYTES, items > MAX_UNKNOWN_ITEMS) {
                    (true, _) => Err(here(Reject::Bytes)),
                    (_, true) => Err(here(Reject::Items)),
                    _ => Ok(items),
                }
            };
            let mut unknown_items = 0;
            // One bit per known key of this site already met (a table has at most seven).
            let mut seen = 0u32;
            let len = match self.head().map_err(here)? {
                Head::Map(len) => len,
                _ => {
                    self.pos = start;
                    let mut count = Count::default();
                    self.item(MAX_UNKNOWN_DEPTH, &mut count).map_err(here)?;
                    let items = charge(start, self.pos, &count)?;
                    if in_header {
                        self.foreign += foreign;
                    }
                    return add_to_file(file_items, items).map_err(here);
                }
            };
            let mut done = 0u64;
            loop {
                match len {
                    Some(len) if done == len => break,
                    None if self.at_break().map_err(here)? => break,
                    _ => {}
                }
                done += 1;
                let entry = self.pos;
                let known = match self.short_text().map_err(here)? {
                    Some((key, len)) => site.known(&key[..len]),
                    None => None,
                };
                let known = match known {
                    Some((bit, name, _)) if seen & (1 << bit) != 0 => {
                        return Err(here(Reject::Repeated(name)));
                    }
                    Some((bit, _, known)) => {
                        seen |= 1 << bit;
                        Some(known)
                    }
                    None => None,
                };
                let mut count = Count::default();
                match known {
                    Some(Known::Kdf) => self.map(Site::Kdf, file_items)?,
                    Some(Known::Slots) => self.slots(file_items)?,
                    Some(Known::Scalar(longest)) => {
                        self.item(MAX_UNKNOWN_DEPTH, &mut count).map_err(here)?;
                        let long = self.pos - entry > longest;
                        if count.containers || (long && !in_header) {
                            // A container, or in a record anything but `ct` that is
                            // longer than this build writes it: an unknown entry.
                            count.items += 1; // the key
                            unknown_items = charge(entry, self.pos, &count)?;
                        } else if long {
                            // Exempt from this map's caps as ever, but not a known key at
                            // a known size: it takes room of the header as a whole.
                            self.foreign += self.pos - entry;
                        }
                    }
                    None => {
                        self.pos = entry;
                        self.item(MAX_UNKNOWN_DEPTH, &mut count).map_err(here)?;
                        self.item(MAX_UNKNOWN_DEPTH, &mut count).map_err(here)?;
                        unknown_items = charge(entry, self.pos, &count)?;
                    }
                }
            }
            if in_header {
                self.foreign += foreign;
            }
            add_to_file(file_items, unknown_items).map_err(here)
        }

        /// The value of `slots`: each element that is a map is walked as a slot. Elements
        /// that are not maps (the typed parser refuses them) are counted together as
        /// unknown data of the array, so a `slots` array of a million integers is not a
        /// way around the caps. Something that is not an array is counted whole.
        fn slots(&mut self, file_items: &mut usize) -> Result<(), VaultError> {
            let start = self.pos;
            let here = |reject: Reject| reject.at(Site::Slot.ctx());
            let Head::Array(len) = self.head().map_err(here)? else {
                self.pos = start;
                return self.map(Site::Slot, file_items);
            };
            let mut strays = Count::default();
            let mut done = 0u64;
            loop {
                match len {
                    Some(len) if done == len => break,
                    None if self.at_break().map_err(here)? => break,
                    _ => {}
                }
                done += 1;
                // Every element counts, whatever it is: the walk stops at the first one
                // past the cap, so a long array costs no more than a full one.
                if done > MAX_SLOTS as u64 {
                    return Err(too_many_slots());
                }
                if self.bytes.get(self.pos).is_some_and(|b| b >> 5 == 5) {
                    self.map(Site::Slot, file_items)?;
                } else {
                    let from = self.pos;
                    self.item(MAX_UNKNOWN_DEPTH, &mut strays).map_err(here)?;
                    if self.pos - from > MAX_UNKNOWN_BYTES {
                        return Err(here(Reject::Bytes));
                    }
                    self.foreign += self.pos - from;
                }
            }
            add_to_file(file_items, strays.items).map_err(here)
        }

        /// The head of the body: a definite-length array whose declared record count fits
        /// the bytes that follow ([`MIN_RECORD_LEN`]). Returns the count; the cursor is at
        /// the first record.
        pub(super) fn body_head(&mut self) -> Result<u64, VaultError> {
            let records = match self.head() {
                Ok(Head::Array(Some(records))) => records,
                Ok(Head::Array(None)) => {
                    return Err(malformed("body: indefinite-length array"));
                }
                Ok(_) => return Err(malformed("body: expected array")),
                Err(reject) => return Err(reject.at("body")),
            };
            let room = (self.bytes.len() - self.pos) as u64;
            if records > room / MIN_RECORD_LEN as u64 {
                return Err(malformed(format!(
                    "body: {records} records declared in {room} bytes"
                )));
            }
            Ok(records)
        }
    }

    fn add_to_file(file_items: &mut usize, items: usize) -> Result<(), Reject> {
        *file_items = file_items.saturating_add(items);
        if *file_items > MAX_UNKNOWN_ITEMS_PER_FILE {
            return Err(Reject::FileItems);
        }
        Ok(())
    }

    /// The bounds on a header: its length, a definite-length map at the top, the
    /// unknown-entry caps on it, its `kdf` map and its slots, the slot count, and the room
    /// kept for known keys ([`MAX_HEADER_FOREIGN_BYTES`]).
    pub(super) fn header(bytes: &[u8], file_items: &mut usize) -> Result<(), VaultError> {
        let foreign = header_foreign_bytes(bytes, file_items)?;
        if foreign > MAX_HEADER_FOREIGN_BYTES {
            return Err(malformed(format!(
                "header: {foreign} bytes of unknown content, more than the \
                 {MAX_HEADER_FOREIGN_BYTES} this build reads"
            )));
        }
        Ok(())
    }

    /// The walk behind [`header`]: every bound but the last, and the count for it (what
    /// [`MAX_HEADER_FOREIGN_BYTES`] limits).
    pub(super) fn header_foreign_bytes(
        bytes: &[u8],
        file_items: &mut usize,
    ) -> Result<usize, VaultError> {
        if bytes.len() > MAX_HEADER_LEN {
            return Err(malformed(format!(
                "header: {} bytes, more than the {MAX_HEADER_LEN} this build reads",
                bytes.len()
            )));
        }
        if bytes.first() == Some(&0xbf) {
            return Err(malformed("header: indefinite-length map"));
        }
        let mut scanner = Scanner::new(bytes);
        scanner.map(Site::Header, file_items)?;
        Ok(scanner.foreign)
    }
}

// ---------------------------------------------------------------------------------------------
// Header
// ---------------------------------------------------------------------------------------------

/// `KeySlot.kind`.
///
/// Forward compatibility (01 §9): a kind string this build does not know is reported as
/// [`SlotKind::Other`] by [`Slot::kind`]; the slot itself is kept as an [`OpaqueSlot`] and
/// never used to unlock.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SlotKind {
    /// KEK = Argon2id(password).
    Password,
    /// KEK held in the Keychain behind Touch ID (phase 4).
    Enclave,
    /// Reserved (v2).
    Recovery,
    /// A kind this build does not know (written by a newer version). Holds the exact on-disk
    /// string. Never produced for a known string.
    Other(String),
}

impl SlotKind {
    pub fn as_str(&self) -> &str {
        match self {
            SlotKind::Password => "password",
            SlotKind::Enclave => "enclave",
            SlotKind::Recovery => "recovery",
            SlotKind::Other(s) => s,
        }
    }

    /// Known kinds only; `None` for anything else.
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "password" => Some(SlotKind::Password),
            "enclave" => Some(SlotKind::Enclave),
            "recovery" => Some(SlotKind::Recovery),
            _ => None,
        }
    }

    /// Total inverse of [`SlotKind::as_str`]: unknown strings become [`SlotKind::Other`].
    pub fn from_raw(s: &str) -> Self {
        Self::parse(s).unwrap_or_else(|| SlotKind::Other(s.to_owned()))
    }
}

/// One wrapped copy of `vault_key` (01 §2) of a *known* kind. Contains only ciphertext, so
/// `Debug` is fine. This crate only ever constructs these with a known [`SlotKind`]; a slot
/// whose `kind` string is unknown is parsed as an [`OpaqueSlot`] instead.
#[derive(Debug, Clone, PartialEq)]
pub struct KeySlot {
    pub id: Uuid,
    pub kind: SlotKind,
    pub nonce: Nonce,
    /// `XChaCha20-Poly1305(vault_key)`: 32 bytes ciphertext + 16 bytes tag.
    pub wrapped_key: [u8; WRAPPED_KEY_LEN],
    /// Unix seconds.
    pub created_at: u64,
    pub extras: Extras,
}

impl KeySlot {
    fn to_value(&self) -> Value {
        build_map(
            vec![
                ("id", bytes(self.id.as_bytes())),
                ("kind", text(self.kind.as_str())),
                ("nonce", bytes(&self.nonce)),
                ("wrapped_key", bytes(&self.wrapped_key)),
                ("created_at", Value::from(self.created_at)),
            ],
            &self.extras,
        )
    }

    /// `id` and `kind` have already been taken from `m` by [`Slot::from_value`].
    fn from_reader(mut m: MapReader, id: Uuid, kind: SlotKind) -> Result<Self, VaultError> {
        let nonce = as_fixed::<NONCE_LEN>(m.required("nonce")?, "slot.nonce")?;
        let wrapped_key =
            as_fixed::<WRAPPED_KEY_LEN>(m.required("wrapped_key")?, "slot.wrapped_key")?;
        let created_at = as_u64(m.required("created_at")?, "slot.created_at")?;
        Ok(Self {
            id,
            kind,
            nonce,
            wrapped_key,
            created_at,
            extras: m.finish()?,
        })
    }
}

/// A slot whose `kind` this build does not know (01 §9 forward compatibility: a newer version
/// added an unlock method). Only `id` (16 bytes) and `kind` (text) are interpreted, so a
/// future kind need not even carry `nonce`/`wrapped_key`; **every other entry of the map is
/// kept verbatim** in `extras` and written back in the slot's original position, so the newer
/// version still finds its slot intact after this build re-saves the file. Never used to
/// unlock; [`UnlockedVault::remove_slot`](crate::UnlockedVault::remove_slot) may drop it by
/// id, and [`UnlockedVault::rotate_vault_key`](crate::UnlockedVault::rotate_vault_key) drops
/// it (its KEK cannot be re-wrapped here, same as an `enclave` slot).
///
/// Interpretation: `id` is required even for unknown kinds (the stricter reading of 01 §2,
/// and the only handle the app has to remove the slot); a missing or mis-sized `id` is
/// `Malformed`. Slot ids must be unique within a header (duplicates are `Malformed`).
///
/// The fields are private so that an `OpaqueSlot` can never carry a *known* kind: one with
/// `kind == "password"` would serialise as a password slot without `nonce`/`wrapped_key`.
/// [`OpaqueSlot::new`] enforces this.
#[derive(Debug, Clone, PartialEq)]
pub struct OpaqueSlot {
    id: Uuid,
    /// The exact on-disk `kind` string (never a known kind).
    kind: String,
    /// Every map entry except `id` and `kind`, verbatim.
    extras: Extras,
}

impl OpaqueSlot {
    /// Build an opaque slot (mainly for tests and fixture generators; the parser builds them
    /// from files).
    ///
    /// # Errors
    ///
    /// `Malformed` if `kind` is a known [`SlotKind`] string (that must be a [`KeySlot`]) or
    /// if `extras` contains an `id` or `kind` key (they would be silently dropped on write).
    pub fn new(id: Uuid, kind: impl Into<String>, extras: Extras) -> Result<Self, VaultError> {
        let kind = kind.into();
        if SlotKind::parse(&kind).is_some() {
            return Err(malformed(format!(
                "opaque slot: {kind:?} is a known slot kind; use KeySlot"
            )));
        }
        if extras
            .iter()
            .any(|(k, _)| matches!(k, Value::Text(s) if s == "id" || s == "kind"))
        {
            return Err(malformed("opaque slot: extras must not contain id or kind"));
        }
        Ok(Self { id, kind, extras })
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    /// The exact on-disk `kind` string.
    pub fn kind(&self) -> &str {
        &self.kind
    }

    /// Every map entry except `id` and `kind`, verbatim (canonical key order when parsed).
    pub fn extras(&self) -> &Extras {
        &self.extras
    }

    fn to_value(&self) -> Value {
        debug_assert!(SlotKind::parse(&self.kind).is_none());
        build_map(
            vec![
                ("id", bytes(self.id.as_bytes())),
                ("kind", text(&self.kind)),
            ],
            &self.extras,
        )
    }
}

/// One entry of `header.slots`: a slot this build can use, or an opaque one it only preserves.
#[derive(Debug, Clone, PartialEq)]
pub enum Slot {
    Key(KeySlot),
    Opaque(OpaqueSlot),
}

impl Slot {
    pub fn id(&self) -> Uuid {
        match self {
            Slot::Key(k) => k.id,
            Slot::Opaque(o) => o.id,
        }
    }

    /// The slot's kind; [`SlotKind::Other`] for an opaque slot.
    pub fn kind(&self) -> SlotKind {
        match self {
            Slot::Key(k) => k.kind.clone(),
            Slot::Opaque(o) => SlotKind::Other(o.kind.clone()),
        }
    }

    pub fn as_key(&self) -> Option<&KeySlot> {
        match self {
            Slot::Key(k) => Some(k),
            Slot::Opaque(_) => None,
        }
    }

    pub fn as_key_mut(&mut self) -> Option<&mut KeySlot> {
        match self {
            Slot::Key(k) => Some(k),
            Slot::Opaque(_) => None,
        }
    }

    /// True for a usable slot of the given known kind.
    pub fn is_key_of(&self, kind: SlotKind) -> bool {
        self.as_key().is_some_and(|k| k.kind == kind)
    }

    fn to_value(&self) -> Value {
        match self {
            Slot::Key(k) => k.to_value(),
            Slot::Opaque(o) => o.to_value(),
        }
    }

    /// Unknown `kind` strings are tolerated (opaque slot); everything else that is wrong with
    /// the map (not a map, duplicate keys, missing or mis-typed `id`/`kind`, and for known
    /// kinds a bad `nonce`/`wrapped_key`/`created_at`) is still `Malformed`.
    fn from_value(value: Value) -> Result<Self, VaultError> {
        let mut m = MapReader::new("slot", value)?;
        let id = as_uuid(m.required("id")?, "slot.id")?;
        let kind_str = as_text(m.required("kind")?, "slot.kind")?;
        match SlotKind::parse(&kind_str) {
            Some(kind) => KeySlot::from_reader(m, id, kind).map(Slot::Key),
            None => Ok(Slot::Opaque(OpaqueSlot {
                id,
                kind: kind_str,
                extras: m.finish()?,
            })),
        }
    }
}

/// The plaintext header map (01 §2). Contains no secrets.
#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    /// The version from the file prefix (not part of the CBOR map). Bound into every AAD.
    pub format_version: u16,
    pub vault_id: Uuid,
    /// Unix seconds.
    pub created_at: u64,
    pub kdf: KdfParams,
    /// Unknown keys inside the `kdf` sub-map.
    pub kdf_extras: Extras,
    /// At least one (opaque slots count). File order is preserved.
    pub slots: Vec<Slot>,
    /// Unix millis of the last change to `slots` or `kdf` (01 §2, optional since v1.1):
    /// password change, slot add/remove, re-calibration, key rotation. `None` when the file
    /// has no such key (every v1.0 writer); treated as 0 by [`Header::slots_stamp`] and by the
    /// header merge (03 §5), which never adopts a peer header that lacks it. Only written
    /// when `Some`, so files that never had the key stay byte-identical through a
    /// structural parse/write round trip; a save through `UnlockedVault::serialize` stamps
    /// a never-stamped header with 1 (L-02, 2026-11-26).
    pub slots_modified_at: Option<Millis>,
    /// `device_id` of the device that made the change `slots_modified_at` records (01 §2,
    /// optional since v1.1, `bytes(16)`). Breaks an exact stamp tie in the header merge:
    /// greater bytes win, the same rule as item metadata (03 §5), so two devices converge;
    /// a missing id sorts below any present one. Written only when `Some` (set together with
    /// the stamp).
    pub slots_device_id: Option<Uuid>,
    /// How many times the vault key has been replaced (01 §2 `key_epoch`, format version 4
    /// only, [`KEY_EPOCH_VERSION`]). Every rotation adds 1, saturating, and the header
    /// merge ranks it right after `format_version` (03 §5), so a header from before a
    /// rotation never wins again.
    ///
    /// Read and written only in a file at version 4 or later. There, absent reads as 0 and
    /// 0 is written as absent, so absence is the **only** spelling of 0: an explicit
    /// `"key_epoch": 0` is `Malformed` (stricter reading of "writers omit it while it is
    /// 0"; a second spelling would be plaintext that the header digest, which hashes the
    /// re-encoded header, could not tell from the first), as is any value that is not a
    /// `u64`. The digest covers it like every header key ([`Header::digest`]).
    ///
    /// Below version 4 this field is always 0 and is never written; a `key_epoch` key in
    /// such a file is not read here: it stays in `extras` under that version's rules for
    /// unknown keys (dropped at unlock below 3, preserved and digest-bound at 3). The
    /// pre-scan (`scan`) lists the name as a known scalar in every version (it does not
    /// know the version): the key must not count against the unknown-entry caps, or the
    /// first rotation of a vault whose header sits at a cap would save a file this build
    /// refuses to parse. The price is that a scalar under this name in a file below 4 is
    /// bounded by the header cap instead of the unknown-entry caps.
    ///
    /// **Unauthenticated until unlock.** Like the rest of the header this is plaintext,
    /// and what [`crate::LockedVault::header`] shows of it is whatever the file says: only
    /// a successful unlock proves that a holder of the vault key wrote it. Nothing may be
    /// decided from the epoch of a locked file. An unlock in turn proves only that: the
    /// epoch is a count kept by whoever holds that file's key, not an order of events.
    pub key_epoch: u64,
    /// Unknown top-level header keys. From [`KEY_EPOCH_VERSION`] on an entry named
    /// `key_epoch` here is never written (the name is the known key's, also while that is
    /// 0 and omitted).
    pub extras: Extras,
}

impl Header {
    /// `slots_modified_at`, with a missing key reading as 0 (older than any real stamp).
    pub fn slots_stamp(&self) -> Millis {
        self.slots_modified_at.unwrap_or(0)
    }

    /// Canonical CBOR bytes of the whole slot set (key *and* opaque slots, in header order).
    /// The final, symmetric tie-break for the header merge (03 §5): when two divergent
    /// headers share `(format_version, slots_modified_at, slots_device_id)` — reachable when
    /// a cloned/duplicated `slots_device_id` writes two different credential changes in the
    /// same millisecond — the side with the greater bytes wins, so both peers converge on the
    /// same header instead of each keeping its own forever. Uses the same canonical encoder as
    /// the item tie-break ([`canonical_bytes`]) and the same slot encoding as [`Header::digest`].
    pub(crate) fn slots_canonical_bytes(&self) -> Vec<u8> {
        canonical_bytes(Value::Array(
            self.slots.iter().map(Slot::to_value).collect(),
        ))
    }

    /// The `kdf` sub-map (known keys plus `kdf_extras`), not yet canonicalised.
    fn kdf_value(&self) -> Value {
        build_map(
            vec![
                ("alg", text(KDF_ALG_ARGON2ID)),
                ("m_cost", Value::from(self.kdf.m_cost_kib)),
                ("t_cost", Value::from(self.kdf.t_cost)),
                ("p_cost", Value::from(self.kdf.p_cost)),
                ("salt", bytes(&self.kdf.salt)),
            ],
            &self.kdf_extras,
        )
    }

    /// `header_digest` (01 §4), appended to [`manifest_aad`] by the writer and by every
    /// unlock path, so a stripped, re-stamped, replaced or spliced header fails the manifest
    /// tag (`Tampered(Manifest)`): only a holder of the vault key can produce a header that
    /// verifies, which is what makes the header merge (03 §5) safe against a file-writing
    /// attacker. The rule depends on `format_version`:
    ///
    /// - **Version 3 and up** ([`PLAINTEXT_BINDING_VERSION`]): always `Some`, the SHA-256 of
    ///   [`Header::to_bytes`], i.e. of the **canonical re-encoding of the parsed header
    ///   map**, which covers the whole of it: `vault_id`, `created_at`, `kdf` (with
    ///   `kdf_extras`), every slot (opaque included, in order), `slots_modified_at` and
    ///   `slots_device_id` when present, and every unknown header key. The input is *not*
    ///   the raw bytes at offsets `10..10 + header_len`: the two coincide only for a
    ///   canonical header (every file this build writes); a non-canonical header with the
    ///   same content (keys in another order) has the same digest, so the digest binds
    ///   content, not byte layout. The prefix (`magic`, `format_version`) is not included:
    ///   the version is in every AAD already.
    /// - **Versions 1 and 2** (v1.1 rule): `Some` only when `slots_modified_at` is `Some`,
    ///   then `SHA-256(canonical CBOR of {"kdf": <kdf map>, "slots": [<slot maps in header
    ///   order, opaque slots included>], "slots_modified_at": u64, "slots_device_id":
    ///   bytes(16) if present})`; `vault_id`, `created_at` and header extras are not bound.
    ///   Files without the stamp (every v1.0 file) keep the exact old 22-byte AAD.
    ///
    /// Either way the input is built from the same values the writer emits and run through
    /// the same canonicaliser, so the digest input equals what this build's writer puts on
    /// disk, and a reader recomputes it from the parsed header regardless of how the file
    /// laid the map out.
    pub fn digest(&self) -> Option<[u8; DIGEST_LEN]> {
        if self.format_version >= PLAINTEXT_BINDING_VERSION {
            return Some(Sha256::digest(self.to_bytes()).into());
        }
        let stamp = self.slots_modified_at?;
        let mut entries = vec![
            (text("kdf"), self.kdf_value()),
            (
                text("slots"),
                Value::Array(self.slots.iter().map(Slot::to_value).collect()),
            ),
            (text("slots_modified_at"), Value::from(stamp)),
        ];
        if let Some(id) = self.slots_device_id {
            entries.push((text("slots_device_id"), bytes(id.as_bytes())));
        }
        let input = encode(&canonicalize(Value::Map(entries)));
        Some(Sha256::digest(&input).into())
    }

    /// The header as a (not yet canonicalised) `Value`.
    pub fn to_value(&self) -> Value {
        let mut known = vec![
            ("vault_id", bytes(self.vault_id.as_bytes())),
            ("created_at", Value::from(self.created_at)),
            ("kdf", self.kdf_value()),
            (
                "slots",
                Value::Array(self.slots.iter().map(Slot::to_value).collect()),
            ),
        ];
        if let Some(stamp) = self.slots_modified_at {
            known.push(("slots_modified_at", Value::from(stamp)));
        }
        if let Some(by) = self.slots_device_id {
            known.push(("slots_device_id", bytes(by.as_bytes())));
        }
        if self.format_version < KEY_EPOCH_VERSION {
            return build_map(known, &self.extras);
        }
        // Version 4: the name is the known key's whether or not it is written (0 is
        // absent), so an unknown entry of that name can never be emitted in its place and
        // read back as an epoch.
        if self.key_epoch != 0 {
            known.push((KEY_EPOCH, Value::from(self.key_epoch)));
            return build_map(known, &self.extras);
        }
        let mut extras = self.extras.clone();
        extras.retain(|(k, _)| k.as_text() != Some(KEY_EPOCH));
        build_map(known, &extras)
    }

    /// Canonical CBOR bytes of the header map (without the 10-byte file prefix).
    pub fn to_bytes(&self) -> Vec<u8> {
        encode(&canonicalize(self.to_value()))
    }

    /// Decode the header map. `format_version` is the value read from the file prefix; it is
    /// stored on the header so the AADs can bind it.
    pub fn from_value(value: Value, format_version: u16) -> Result<Self, VaultError> {
        let mut m = MapReader::new("header", value)?;
        let vault_id = as_uuid(m.required("vault_id")?, "header.vault_id")?;
        let created_at = as_u64(m.required("created_at")?, "header.created_at")?;

        let mut k = MapReader::new("header.kdf", m.required("kdf")?)?;
        let alg = as_text(k.required("alg")?, "kdf.alg")?;
        if alg != KDF_ALG_ARGON2ID {
            return Err(malformed(format!(
                "kdf.alg: unsupported algorithm {}",
                quoted(&alg)
            )));
        }
        let kdf = KdfParams {
            m_cost_kib: as_u32(k.required("m_cost")?, "kdf.m_cost")?,
            t_cost: as_u32(k.required("t_cost")?, "kdf.t_cost")?,
            p_cost: as_u32(k.required("p_cost")?, "kdf.p_cost")?,
            salt: as_fixed::<32>(k.required("salt")?, "kdf.salt")?,
        };
        kdf.validate()?;
        let kdf_extras = k.finish()?;

        let slots = as_array(m.required("slots")?, "header.slots")?;
        // The pre-scan refuses this before anything is decoded; repeated here for a
        // caller that hands in a value it decoded itself.
        if slots.len() > MAX_SLOTS {
            return Err(too_many_slots());
        }
        let slots = slots
            .into_iter()
            .map(Slot::from_value)
            .collect::<Result<Vec<_>, _>>()?;
        if slots.is_empty() {
            return Err(malformed("header.slots: at least one slot required"));
        }
        // Ids are the only handle `unlock_with_kek` / `remove_slot` have; a duplicate (e.g. an
        // opaque slot shadowing an enclave slot's id) would make lookups order-dependent.
        let mut ids = BTreeSet::new();
        if let Some(dup) = slots.iter().map(Slot::id).find(|id| !ids.insert(*id)) {
            return Err(malformed(format!("header.slots: duplicate slot id {dup}")));
        }
        // Optional (v1.1). Missing or `null` reads as "never stamped" (same for
        // `slots_device_id` below): no digest is then bound into the manifest AAD, exactly as
        // for a file that lacks the keys. Any other non-u64 / non-bytes(16) value is
        // structural damage, like every other known key.
        let slots_modified_at = match m.take("slots_modified_at") {
            None | Some(Value::Null) => None,
            Some(v) => Some(as_u64(v, "header.slots_modified_at")?),
        };
        let slots_device_id = match m.take("slots_device_id") {
            None | Some(Value::Null) => None,
            Some(v) => Some(as_uuid(v, "header.slots_device_id")?),
        };
        // Version 4 only (01 §2). Below it the key is not taken: it stays in the map and
        // lands in `extras` like any unknown key, uninterpreted.
        let key_epoch = if format_version < KEY_EPOCH_VERSION {
            0
        } else {
            match m.take(KEY_EPOCH) {
                None => 0,
                Some(v) => match as_u64(v, "header.key_epoch")? {
                    0 => return Err(malformed("header.key_epoch: 0 is written as absent")),
                    epoch => epoch,
                },
            }
        };
        Ok(Self {
            format_version,
            vault_id,
            created_at,
            kdf,
            kdf_extras,
            slots,
            slots_modified_at,
            slots_device_id,
            key_epoch,
            extras: m.finish()?,
        })
    }

    /// Parse header bytes (the CBOR map only); see [`Header::from_value`]. The bounds of
    /// the pre-scan apply first: [`MAX_HEADER_LEN`], a definite-length map, and the
    /// unknown-entry caps ([`MAX_UNKNOWN_BYTES`], [`MAX_UNKNOWN_ITEMS`],
    /// [`MAX_UNKNOWN_DEPTH`]) on the header, its `kdf` map and each slot.
    pub fn from_bytes(bytes: &[u8], format_version: u16) -> Result<Self, VaultError> {
        Self::from_bytes_bounded(bytes, format_version, &mut 0)
    }

    /// [`Header::from_bytes`] as part of a file: `file_items` carries the count for
    /// [`MAX_UNKNOWN_ITEMS_PER_FILE`] on into the body.
    fn from_bytes_bounded(
        bytes: &[u8],
        format_version: u16,
        file_items: &mut usize,
    ) -> Result<Self, VaultError> {
        scan::header(bytes, file_items)?;
        Self::from_value(decode_exact(bytes, "header")?, format_version)
    }
}

// ---------------------------------------------------------------------------------------------
// Body records
// ---------------------------------------------------------------------------------------------

/// The error for a header with more than [`MAX_SLOTS`] slots, from the pre-scan, the typed
/// parser and the slot-adding calls alike.
pub(crate) fn too_many_slots() -> VaultError {
    malformed(format!("header.slots: more than {MAX_SLOTS} slots"))
}

/// The header key of [`Header::key_epoch`].
pub(crate) const KEY_EPOCH: &str = "key_epoch";

const RECORD_ITEM: &str = "item";
const RECORD_MANIFEST: &str = "manifest";

/// An encrypted item (01 §4). Ciphertext only; `Debug` is fine.
#[derive(Debug, Clone, PartialEq)]
pub struct ItemRecord {
    pub id: Uuid,
    pub modified_at: Millis,
    pub nonce: Nonce,
    /// `XChaCha20-Poly1305(CBOR(ItemPlain))` under `item_key`.
    pub ct: Vec<u8>,
    /// Unknown record-level keys. Plaintext; from format version 3 on bound into the
    /// manifest through [`ManifestEntry::extras_digest`], unauthenticated below that.
    pub extras: Extras,
}

/// The map of an item record (01 §4) from its parts, not yet canonicalised. The one place
/// the shape is written down: [`ItemRecord::to_value`] passes the record's own parts and
/// [`FileLen`] an empty `ct`, to measure everything around the ciphertext.
fn item_record_value(
    id: Uuid,
    modified_at: Millis,
    nonce: &Nonce,
    ct: &[u8],
    extras: &Extras,
) -> Value {
    build_map(
        vec![
            ("t", text(RECORD_ITEM)),
            ("id", bytes(id.as_bytes())),
            ("modified_at", Value::from(modified_at)),
            ("nonce", bytes(nonce)),
            ("ct", bytes(ct)),
        ],
        extras,
    )
}

/// The map of the manifest record (01 §4) from its parts; see [`item_record_value`].
fn manifest_record_value(nonce: &Nonce, ct: &[u8], extras: &Extras) -> Value {
    build_map(
        vec![
            ("t", text(RECORD_MANIFEST)),
            ("nonce", bytes(nonce)),
            ("ct", bytes(ct)),
        ],
        extras,
    )
}

impl ItemRecord {
    fn to_value(&self) -> Value {
        item_record_value(
            self.id,
            self.modified_at,
            &self.nonce,
            &self.ct,
            &self.extras,
        )
    }

    fn from_reader(mut m: MapReader) -> Result<Self, VaultError> {
        let id = as_uuid(m.required("id")?, "item.id")?;
        let modified_at = as_u64(m.required("modified_at")?, "item.modified_at")?;
        let nonce = as_fixed::<NONCE_LEN>(m.required("nonce")?, "item.nonce")?;
        let ct = as_bytes(m.required("ct")?, "item.ct")?;
        Ok(Self {
            id,
            modified_at,
            nonce,
            ct,
            extras: m.finish()?,
        })
    }
}

/// The encrypted manifest (01 §4), always the last record.
#[derive(Debug, Clone, PartialEq)]
pub struct ManifestRecord {
    pub nonce: Nonce,
    /// `XChaCha20-Poly1305(CBOR([[id, modified_at], ...]))` under `manifest_key`.
    pub ct: Vec<u8>,
    /// Unknown record-level keys. Plaintext; from format version 3 on bound into the
    /// manifest AAD through [`manifest_record_digest`], unauthenticated below that.
    pub extras: Extras,
}

impl ManifestRecord {
    fn to_value(&self) -> Value {
        manifest_record_value(&self.nonce, &self.ct, &self.extras)
    }

    fn from_reader(mut m: MapReader) -> Result<Self, VaultError> {
        let nonce = as_fixed::<NONCE_LEN>(m.required("nonce")?, "manifest.nonce")?;
        let ct = as_bytes(m.required("ct")?, "manifest.ct")?;
        Ok(Self {
            nonce,
            ct,
            extras: m.finish()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
enum Record {
    Item(ItemRecord),
    Manifest(ManifestRecord),
}

impl Record {
    fn from_value(value: Value) -> Result<Self, VaultError> {
        let mut m = MapReader::new("record", value)?;
        let t = as_text(m.required("t")?, "record.t")?;
        match t.as_str() {
            RECORD_ITEM => ItemRecord::from_reader(m).map(Record::Item),
            RECORD_MANIFEST => ManifestRecord::from_reader(m).map(Record::Manifest),
            other => Err(malformed(format!(
                "record.t: unknown record type {}",
                quoted(&other)
            ))),
        }
    }
}

/// A fully parsed (still encrypted) vault file: header + item records + manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct VaultFile {
    pub header: Header,
    /// In file order.
    pub items: Vec<ItemRecord>,
    pub manifest: ManifestRecord,
}

impl VaultFile {
    /// Parse the whole file layout (01 §1). Rejects bad magic, newer versions, a `header_len`
    /// past EOF, trailing bytes after the body array, a body without a manifest, and a manifest
    /// that is not the last record.
    ///
    /// Nothing here uses a key, so what a file can make this function allocate is bounded
    /// before it is decoded (the pre-scan above this section; security review 2026-11-28
    /// L-28): a header longer than [`MAX_HEADER_LEN`], an indefinite-length header map or
    /// body array (no build of this project wrote one), a body that declares more records
    /// than [`MIN_RECORD_LEN`] allows for its length, unknown entries past
    /// [`MAX_UNKNOWN_BYTES`], [`MAX_UNKNOWN_ITEMS`] or [`MAX_UNKNOWN_DEPTH`] in one map or
    /// [`MAX_UNKNOWN_ITEMS_PER_FILE`] in all, and a known key that appears twice in its
    /// map (see [`MAX_UNKNOWN_BYTES`]) are `Malformed`. The body is then decoded one
    /// record at a time, so the transient value tree never spans more than a record and
    /// the peak stays near the size of the file.
    pub fn parse(bytes: &[u8]) -> Result<Self, VaultError> {
        if bytes.len() < MAGIC.len() {
            return Err(VaultError::Truncated);
        }
        if bytes[..MAGIC.len()] != MAGIC {
            return Err(VaultError::BadMagic);
        }
        if bytes.len() < PREFIX_LEN {
            return Err(VaultError::Truncated);
        }
        let version = u16::from_be_bytes([bytes[4], bytes[5]]);
        if !(MIN_FORMAT_VERSION..=FORMAT_VERSION).contains(&version) {
            return Err(VaultError::UnsupportedVersion(version));
        }
        let header_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]) as usize;
        let body_start = PREFIX_LEN
            .checked_add(header_len)
            .ok_or(VaultError::Truncated)?;
        if body_start > bytes.len() {
            return Err(VaultError::Truncated);
        }
        let mut unknown_items = 0;
        let header = Header::from_bytes_bounded(
            &bytes[PREFIX_LEN..body_start],
            version,
            &mut unknown_items,
        )?;

        let body = &bytes[body_start..];
        let mut scanner = scan::Scanner::new(body);
        let declared = scanner.body_head()?;
        // Sized once: `declared` is at most `body.len() / MIN_RECORD_LEN`, so this is
        // bounded by the file (about 1.5 times the body at worst) and never regrown.
        let mut items = Vec::with_capacity(usize::try_from(declared).unwrap_or(0));
        // The last manifest record seen, whether it was the last record so far, and
        // whether there was more than one.
        let (mut manifest, mut manifest_last, mut manifests) = (None, false, 0usize);
        for _ in 0..declared {
            let start = scanner.pos();
            scanner.map(scan::Site::Record, &mut unknown_items)?;
            let record = decode_exact(&body[start..scanner.pos()], "body")?;
            match Record::from_value(record)? {
                Record::Item(item) => {
                    items.push(item);
                    manifest_last = false;
                }
                Record::Manifest(m) => {
                    manifest = Some(m);
                    manifest_last = true;
                    manifests += 1;
                }
            }
        }
        if scanner.pos() != body.len() {
            return Err(malformed(format!(
                "body: {} trailing bytes after CBOR item",
                body.len() - scanner.pos()
            )));
        }
        let manifest = match manifest {
            Some(m) if manifest_last && manifests == 1 => m,
            Some(_) if manifest_last => {
                return Err(malformed("body: manifest must be the last record"));
            }
            _ if declared == 0 => return Err(malformed("body: empty, manifest missing")),
            _ => return Err(malformed("body: last record is not the manifest")),
        };
        Ok(Self {
            header,
            items,
            manifest,
        })
    }

    /// Serialise to the 01 §1 layout with a canonical header and body. The prefix carries
    /// `header.format_version`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let header = self.header.to_bytes();
        let header_len = u32::try_from(header.len()).expect("header exceeds 4 GiB");
        let mut body: Vec<Value> = self.items.iter().map(ItemRecord::to_value).collect();
        body.push(self.manifest.to_value());
        let body = encode(&canonicalize(Value::Array(body)));

        let mut out = Vec::with_capacity(PREFIX_LEN + header.len() + body.len());
        out.extend_from_slice(&MAGIC);
        out.extend_from_slice(&self.header.format_version.to_be_bytes());
        out.extend_from_slice(&header_len.to_be_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(&body);
        out
    }
}

/// The exact length of the file [`VaultFile::to_bytes`] writes for a vault, from the
/// lengths of its plaintexts alone: nothing is sealed, hashed or keyed, and no ciphertext
/// is allocated (`UnlockedVault::serialized_len`).
///
/// It is the writer's own code wherever a length depends on content: the header is
/// [`Header::to_bytes`], a record is the map [`ItemRecord::to_value`] and
/// [`ManifestRecord::to_value`] build ([`item_record_value`], [`manifest_record_value`])
/// encoded with an empty `ct`, a manifest entry is [`manifest_entry_value`], and whether an
/// entry carries a hash or a digest is asked of the predicates the writer uses. So a key
/// added to a record, an entry element added for a new version or a change to which
/// unknown keys are written is measured without a change here. What is stated a second
/// time, and only here, is arithmetic the format fixes:
///
/// - an AEAD ciphertext is its plaintext plus the 16-byte tag ([`crate::crypto::TAG_LEN`]);
/// - a byte string of `n` bytes is [`head_len`]`(n) + n` bytes, so a record with a real
///   ciphertext is the record with an empty one, less that one-byte head, plus this;
/// - an array is [`head_len`] of its element count followed by its elements, for the
///   manifest payload (one entry per item) and the body (the items and the manifest);
/// - hashes and digests are [`DIGEST_LEN`] bytes whatever they cover, nonces
///   [`NONCE_LEN`] whatever their value.
///
/// `serialize` asserts the agreement on every call in debug builds, and
/// `tests/serialized_len.rs` holds the property over every fixture and across the head
/// boundaries.
pub(crate) struct FileLen {
    version: u16,
    header: usize,
    /// Item records measured so far.
    items: usize,
    /// Their encoded length.
    records: usize,
    /// The encoded length of their manifest entries.
    entries: usize,
}

impl FileLen {
    /// For a file written with `header` (its version decides the manifest entry shape).
    pub(crate) fn new(header: &Header) -> Self {
        Self {
            version: header.format_version,
            header: header.to_bytes().len(),
            items: 0,
            records: 0,
            entries: 0,
        }
    }

    /// Count the record of one item whose `ItemPlain` encodes to `plain_len` bytes, and
    /// its manifest entry. `extras` are the record's unknown plaintext keys.
    pub(crate) fn item(
        &mut self,
        id: Uuid,
        modified_at: Millis,
        extras: &Extras,
        plain_len: usize,
    ) {
        let record = item_record_value(id, modified_at, &[0; NONCE_LEN], &[], extras);
        self.records += Self::sealed_record_len(record, plain_len);
        // Placeholders of the right size: the elements' values never change a length.
        let entry = ManifestEntry {
            id,
            modified_at,
            record_hash: has_record_hash(self.version).then_some([0; DIGEST_LEN]),
            extras_digest: has_item_record_digest(self.version, extras).then_some([0; DIGEST_LEN]),
        };
        self.entries += encode(&manifest_entry_value(&entry)).len();
        self.items += 1;
    }

    /// The length of the whole file; `manifest_extras` are the manifest record's unknown
    /// plaintext keys.
    pub(crate) fn finish(self, manifest_extras: &Extras) -> usize {
        let manifest_plain = head_len_of(self.items) + self.entries;
        let manifest = manifest_record_value(&[0; NONCE_LEN], &[], manifest_extras);
        let manifest = Self::sealed_record_len(manifest, manifest_plain);
        let body = head_len_of(self.items + 1) + self.records + manifest;
        PREFIX_LEN + self.header + body
    }

    /// The encoded length of `record`, a record map built with an empty `ct`, once its
    /// `ct` is the ciphertext of a `plain_len`-byte plaintext.
    fn sealed_record_len(record: Value, plain_len: usize) -> usize {
        let ct_len = plain_len + TAG_LEN;
        let empty_ct = head_len(0);
        encode(&canonicalize(record)).len() - empty_ct + head_len_of(ct_len) + ct_len
    }
}

// ---------------------------------------------------------------------------------------------
// ItemPlain and manifest payloads
// ---------------------------------------------------------------------------------------------

fn attachment_to_value(a: &AttachmentRef) -> Value {
    build_map(
        vec![
            ("id", bytes(a.id.as_bytes())),
            ("name", text(&a.name)),
            ("size", Value::from(a.size)),
            ("key", bytes(a.key.as_ref())),
            (
                "chunk_nonces",
                Value::Array(a.chunk_nonces.iter().map(|n| bytes(n)).collect()),
            ),
            ("added_at", Value::from(a.added_at)),
        ],
        &a.extras,
    )
}

/// Decode one `AttachmentRef`. Besides types and lengths, the two invariants of 01 §4 that a
/// blob can never satisfy if broken are enforced here (stricter reading) via
/// [`validate_ref`]: `size` is at most `MAX_ATTACHMENT_SIZE` and
/// `len(chunk_nonces) == max(1, ceil(size / chunk_size))`.
fn attachment_from_value(value: Value) -> Result<AttachmentRef, VaultError> {
    let mut m = MapReader::sealed("attachment", value)?;
    let id = as_uuid(m.required("id")?, "attachment.id")?;
    let name = as_text(m.required("name")?, "attachment.name")?;
    let size = as_u64(m.required("size")?, "attachment.size")?;
    let key = as_key(m.required("key")?, "attachment.key")?;
    let chunk_nonces = as_array(m.required("chunk_nonces")?, "attachment.chunk_nonces")?
        .into_iter()
        .map(|n| as_fixed::<NONCE_LEN>(n, "attachment.chunk_nonces[]"))
        .collect::<Result<Vec<_>, _>>()?;
    let added_at = as_u64(m.required("added_at")?, "attachment.added_at")?;
    let r = AttachmentRef {
        id,
        name,
        size,
        key,
        chunk_nonces,
        added_at,
        extras: m.finish()?,
    };
    validate_ref(&r).map_err(|e| malformed(format!("attachment {id}: {e}")))?;
    Ok(r)
}

fn attachment_tombstone_to_value(t: &AttachmentTombstone) -> Value {
    Value::Map(vec![
        (text("id"), bytes(t.id.as_bytes())),
        (text("removed_at"), Value::from(t.removed_at)),
    ])
}

fn attachment_tombstone_from_value(value: Value) -> Result<AttachmentTombstone, VaultError> {
    let mut m = MapReader::sealed("removed_attachment", value)?;
    let id = as_uuid(m.required("id")?, "removed_attachment.id")?;
    let removed_at = as_u64(m.required("removed_at")?, "removed_attachment.removed_at")?;
    // No extras slot (like HistoryEntry); unknown keys here are dropped.
    Ok(AttachmentTombstone { id, removed_at })
}

/// `ItemPlain.icon` (01 §4, v1.2): `{ "kind": tstr, "value": tstr, "color": tstr }` plus
/// preserved unknown keys. `color` is emitted only when `Some`.
pub(crate) fn icon_to_value(i: &ItemIcon) -> Value {
    let mut known = vec![("kind", text(&i.kind)), ("value", text(&i.value))];
    if let Some(c) = &i.color {
        known.push(("color", text(c)));
    }
    build_map(known, &i.extras)
}

/// Strict on types (same policy as `attachment_from_value`): the value must be a map with
/// text `kind` and `value`; `color` may be absent or null, otherwise text. Anything else is
/// `Malformed`, which fails the whole unlock like any other malformed item payload.
fn icon_from_value(value: Value) -> Result<ItemIcon, VaultError> {
    let mut m = MapReader::sealed("icon", value)?;
    let kind = as_text(m.required("kind")?, "icon.kind")?;
    let value = as_text(m.required("value")?, "icon.value")?;
    let color = opt_text(m.take("color"), "icon.color")?;
    Ok(ItemIcon {
        kind,
        value,
        color,
        extras: m.finish()?,
    })
}

/// `Field` map (01 §4). `id` is always written (format version 2 shape, also into a version
/// 1 file, where an older reader keeps it as an unknown key). `icon` is written only when
/// the field has a non-empty one ([`Field::icon_name`]); without it the key is not reserved,
/// so an `icon` entry in `extras` is emitted verbatim (the same rule as `removed_history`:
/// the reader never produces such an extra, it is how tests write a `null` or a wrong type).
///
/// From [`VALUE_ID_VERSION`] on the map also carries `rev` (`bytes(16)`) and, when the field
/// has any, `prior` (`[[rev, stamp], ...]`, newest first by `(stamp, rev)`); both names are
/// then the format's own and an extra of either name is never written (`rev` is always
/// written, `prior` is reserved). Below it neither member is written, whatever the field
/// holds.
fn field_to_value(f: &Field, format_version: u16) -> Value {
    let ids = format_version >= VALUE_ID_VERSION;
    let mut known = vec![
        ("id", bytes(f.id.as_bytes())),
        ("name", text(&f.name)),
        ("kind", text(f.kind_str())),
        ("value", text(f.value.expose_secret())),
        ("modified_at", Value::from(f.modified_at)),
        ("section", f.section.as_deref().map_or(Value::Null, text)),
    ];
    if let Some(icon) = f.icon_name() {
        known.push(("icon", text(icon)));
    }
    if ids {
        // A field without an id is written under the one the conversion to format 5 gives
        // it: a payload at 5 always reads back. Never relied on, see `lineage::has_ids`.
        let derived = || Rev::for_value(f.id, f.value.expose_secret());
        let rev = f
            .rev
            .as_ref()
            .map_or_else(|| bytes(derived().as_bytes()), |r| bytes(r.as_bytes()));
        known.push(("rev", rev));
    }
    // `prior` belongs to an id the field has: under the derived one above it starts empty.
    if ids && f.rev.is_some() && !f.prior.is_empty() {
        let pairs = newest_first(&f.prior, |(rev, at)| (*at, rev))
            .into_iter()
            .map(|(rev, at)| Value::Array(vec![bytes(rev.as_bytes()), Value::from(*at)]));
        known.push(("prior", Value::Array(pairs.collect())));
    }
    let reserved: &[&str] = if ids { &["prior"] } else { &[] };
    build_map_reserving(known, reserved, &f.extras)
}

/// Canonical CBOR bytes of one field map (the exact bytes the writer emits for it inside
/// `fields`). Used by the merge as the final, symmetric tie-break between two versions of
/// the same field (03 §5). Holds the plaintext value, hence zeroizing. The shape below
/// [`VALUE_ID_VERSION`], always: this is the frozen format 4 merge's tie-break.
pub(crate) fn field_canonical_bytes(f: &Field) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(encode(&canonicalize(field_to_value(f, PRE_VALUE_ID))))
}

/// The format 5 merge's tie-break between two copies of one field that carry the same `rev`
/// at the same stamp (`docs/format-5-design.md` §4 "Field merge"): the canonical CBOR bytes
/// of the field map exactly as the writer emits it at [`VALUE_ID_VERSION`], `rev` included,
/// with the `prior` entry left out. `prior` is unioned by every merge, so bytes that held it
/// would make the winner depend on which copies had met before. Holds the plaintext value,
/// hence zeroizing.
pub(crate) fn field_tie_bytes(f: &Field) -> Zeroizing<Vec<u8>> {
    let mut map = field_to_value(f, VALUE_ID_VERSION);
    if let Value::Map(entries) = &mut map {
        entries.retain(|(key, _)| key.as_text() != Some("prior"));
    }
    Zeroizing::new(encode(&canonicalize(map)))
}

/// Canonical CBOR bytes of any value; the merge's symmetric tie-break for item attributes.
pub(crate) fn canonical_bytes(v: Value) -> Vec<u8> {
    encode(&canonicalize(v))
}

/// Decode one field. The returned `bool` is `true` when the map carried an `id`; otherwise
/// (allowed for `format_version == 1` only) `Field::id` is `Uuid::nil()` and the caller
/// derives it, see [`decode_item_plain`]. A version 2 field without an `id`, and a
/// present-but-not-16-bytes `id` under any version, is `Malformed`.
fn field_from_value(value: Value, format_version: u16) -> Result<(Field, bool), VaultError> {
    let mut m = MapReader::sealed("field", value)?;
    let id = match m.take("id") {
        Some(v) => Some(as_uuid(v, "field.id")?),
        None if format_version >= 2 => {
            return Err(malformed("field: missing key \"id\" (format version 2)"));
        }
        None => None,
    };
    let name = as_text(m.required("name")?, "field.name")?;
    // Unknown kind strings (including the removed `"number"`) become `FieldKind::Other` +
    // `kind_raw` (01 §9); only a non-text `kind` is structural damage.
    let kind_str = as_text(m.required("kind")?, "field.kind")?;
    let kind = FieldKind::parse(&kind_str).unwrap_or(FieldKind::Other);
    let kind_raw = (kind == FieldKind::Other).then_some(kind_str);
    let value = SecretString::new(as_text(m.required("value")?, "field.value")?);
    let modified_at = as_u64(m.required("modified_at")?, "field.modified_at")?;
    let section = opt_text(m.take("section"), "field.section")?;
    // Missing, null and "" are all "no icon" (01 §4); any other non-text is structural.
    let icon = opt_text(m.take("icon"), "field.icon")?.filter(|s| !s.is_empty());
    // From `VALUE_ID_VERSION` on `rev` is required and `prior` is read; below it neither
    // key is taken, so both stay in `extras` like any unknown key and are never interpreted.
    let (rev, prior) = if format_version >= VALUE_ID_VERSION {
        let rev = as_rev(m.required("rev")?, "field.rev")?;
        let prior = match m.take("prior") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => prior_from_value(v)?,
        };
        (Some(rev), prior)
    } else {
        (None, Vec::new())
    };
    Ok((
        Field {
            id: id.unwrap_or(Uuid::nil()),
            name,
            kind,
            kind_raw,
            value,
            modified_at,
            section,
            icon,
            rev,
            prior,
            extras: m.finish()?,
        },
        id.is_some(),
    ))
}

/// `Field.prior` (format 5): an array of `[rev, stamp]` pairs, read in the order given.
/// Anything else, a pair of another length included, is `Malformed`.
fn prior_from_value(value: Value) -> Result<Vec<(Rev, Millis)>, VaultError> {
    as_array(value, "field.prior")?
        .into_iter()
        .map(|pair| {
            let mut parts = as_array(pair, "field.prior[]")?.into_iter();
            let (Some(rev), Some(at), None) = (parts.next(), parts.next(), parts.next()) else {
                return Err(malformed("field.prior[]: expected [rev, stamp]"));
            };
            let rev = as_rev(rev, "field.prior[].rev")?;
            Ok((rev, as_u64(at, "field.prior[].stamp")?))
        })
        .collect()
}

/// By position, [`Field::derived_id`] of every decoded field that carries no id of its own
/// (`false` in the pair) and the nil id, which the caller never reads, for one that does.
/// The ordinal of a field is the number of earlier fields of the same name (01 §9), ids
/// present or not, kept as one running count per name: one map update per field. The count
/// used to be taken over the whole prefix again for every field, quadratic in the length of
/// an item that only a key holder can write but that any supplied version 1 vault may hold
/// (security scan 2026-12-05, finding 37). Names are compared as exact bytes, as before, so
/// the ids are the same ones. Empty when every field has an id (every item of a version 2
/// or later file): that path builds no map. The names are borrowed, never copied.
fn derived_field_ids(decoded: &[(Field, bool)], item_id: Uuid) -> Vec<Uuid> {
    if decoded.iter().all(|(_, explicit)| *explicit) {
        return Vec::new();
    }
    let mut seen: HashMap<&str, usize> = HashMap::with_capacity(decoded.len());
    decoded
        .iter()
        .map(|(field, explicit)| {
            let earlier = seen.entry(field.name.as_str()).or_insert(0);
            let ordinal = *earlier;
            *earlier += 1;
            if *explicit {
                Uuid::nil()
            } else {
                Field::derived_id(item_id, &field.name, ordinal)
            }
        })
        .collect()
}

/// Decode `item.fields`. Fields of a version 1 file that carry no `id` get
/// [`Field::derived_id`] with the ordinal counted over *all* earlier fields of the same
/// name in the array (ids present or not, so the ordinal of a given field never depends on
/// which of its siblings were already migrated). Ids must then be unique within the item;
/// a duplicate (two explicit ids, or an explicit id colliding with a derived one) is
/// `Malformed` because every operation addresses fields by id.
fn fields_from_value(
    value: Value,
    item_id: Uuid,
    format_version: u16,
) -> Result<Vec<Field>, VaultError> {
    let decoded = as_array(value, "item.fields")?
        .into_iter()
        .map(|f| field_from_value(f, format_version))
        .collect::<Result<Vec<_>, _>>()?;
    let derived = derived_field_ids(&decoded, item_id);
    let mut fields = Vec::with_capacity(decoded.len());
    for (i, (mut field, explicit)) in decoded.into_iter().enumerate() {
        if !explicit {
            // `derived` is empty only when every field is explicit.
            field.id = derived[i];
        }
        fields.push(field);
    }
    let mut seen = BTreeSet::new();
    if let Some(dup) = fields.iter().map(|f| f.id).find(|id| !seen.insert(*id)) {
        return Err(malformed(format!("item.fields: duplicate field id {dup}")));
    }
    Ok(fields)
}

/// `HistoryEntry` map (01 §4). `field_id` (format version 2) is written only when `Some`;
/// `rev` always from [`VALUE_ID_VERSION`] on. `item_id` is the namespace of a derived id.
fn history_to_value(h: &HistoryEntry, format_version: u16, item_id: Uuid) -> Value {
    let mut entries = vec![
        (text("value"), text(h.value.expose_secret())),
        (text("replaced_at"), Value::from(h.replaced_at)),
    ];
    if let Some(id) = h.field_id {
        entries.push((text("field_id"), bytes(id.as_bytes())));
    }
    if format_version >= VALUE_ID_VERSION {
        // The same backstop as for a field; from the stamp as held, which nothing has
        // clamped while the entry had no id (`lineage::normalize`).
        let namespace = h.field_id.unwrap_or(item_id);
        let derived = || Rev::for_entry(namespace, h.replaced_at, h.value.expose_secret());
        let rev = h
            .rev
            .as_ref()
            .map_or_else(|| bytes(derived().as_bytes()), |r| bytes(r.as_bytes()));
        entries.push((text("rev"), rev));
    }
    Value::Map(entries)
}

fn history_from_value(value: Value, format_version: u16) -> Result<HistoryEntry, VaultError> {
    let mut m = MapReader::sealed("history", value)?;
    let value = SecretString::new(as_text(m.required("value")?, "history.value")?);
    let replaced_at = as_u64(m.required("replaced_at")?, "history.replaced_at")?;
    // Optional (format version 2): missing or null is "unknown field"; anything else must
    // be 16 bytes.
    let field_id = match m.take("field_id") {
        None | Some(Value::Null) => None,
        Some(v) => Some(as_uuid(v, "history.field_id")?),
    };
    // Required from `VALUE_ID_VERSION` on; below it an unknown key like any other.
    let rev = match format_version >= VALUE_ID_VERSION {
        true => Some(as_rev(m.required("rev")?, "history.rev")?),
        false => None,
    };
    // HistoryEntry has no extras slot; unknown keys here are dropped.
    Ok(HistoryEntry {
        value,
        replaced_at,
        field_id,
        rev,
    })
}

/// One `removed_history_ids` marker (format 5): `{ "rev": bytes(16), "removed_at": u64 }`.
fn history_tombstone_to_value(t: &HistoryTombstone) -> Value {
    Value::Map(vec![
        (text("rev"), bytes(t.rev.as_bytes())),
        (text("removed_at"), Value::from(t.removed_at)),
    ])
}

fn history_tombstone_from_value(value: Value) -> Result<HistoryTombstone, VaultError> {
    let mut m = MapReader::sealed("removed_history_id", value)?;
    let rev = as_rev(m.required("rev")?, "removed_history_id.rev")?;
    let removed_at = as_u64(m.required("removed_at")?, "removed_history_id.removed_at")?;
    // No extras slot (like FieldTombstone); unknown keys here are dropped.
    Ok(HistoryTombstone { rev, removed_at })
}

fn field_tombstone_to_value(t: &FieldTombstone) -> Value {
    Value::Map(vec![
        (text("id"), bytes(t.id.as_bytes())),
        (text("removed_at"), Value::from(t.removed_at)),
    ])
}

fn field_tombstone_from_value(value: Value) -> Result<FieldTombstone, VaultError> {
    let mut m = MapReader::sealed("removed_field", value)?;
    let id = as_uuid(m.required("id")?, "removed_field.id")?;
    let removed_at = as_u64(m.required("removed_at")?, "removed_field.removed_at")?;
    // No extras slot (like AttachmentTombstone); unknown keys here are dropped.
    Ok(FieldTombstone { id, removed_at })
}

/// Canonical CBOR of `ItemPlain` (01 §4), ready to be sealed. The output is zeroized on drop;
/// the intermediate `ciborium::Value` tree is not (it cannot be), which is an accepted
/// limitation of using a generic CBOR model.
///
/// `attachments` is always written (as `[]` when the item has none); `removed_attachments`
/// (`[{ "id": bytes(16), "removed_at": u64 }]`), `removed_fields` (same shape, format
/// version 2) and `removed_history` (`[u64]`, stamps newest first) are optional keys written
/// only when non-empty, so files without removals keep their v1 byte layout. `icon` (v1.2,
/// `{ "kind", "value", "color"? }` plus extras) and `created_at` (v1.3, `u64` unix millis)
/// are likewise written only when `Some`, as are the four per-attribute stamps
/// `title_modified_at`, `favorite_modified_at`, `tags_modified_at`, `icon_modified_at`
/// (`u64`, 2026-10-31). Every field carries its `id` and every history
/// entry with a known field carries `field_id`, whatever the file's version. No `kind` key
/// is written (removed 2026-10-30); one read from an older file is in `item.extras` and is
/// re-emitted from there, unchanged.
///
/// This is the payload of every format version **below [`VALUE_ID_VERSION`]**: no `rev`,
/// `prior` or `removed_history_ids` is written, whatever the item holds. It is also the
/// frozen format 4 merge's item tie-break. [`encode_item_plain_for`] writes the payload of
/// a given version.
pub fn encode_item_plain(item: &Item) -> Zeroizing<Vec<u8>> {
    encode_item_plain_for(PRE_VALUE_ID, item)
}

/// A format version below [`VALUE_ID_VERSION`]; every one of them has the same payload.
const PRE_VALUE_ID: u16 = VALUE_ID_VERSION - 1;

/// [`encode_item_plain`] for a file at `format_version`. Below [`VALUE_ID_VERSION`] the
/// output is exactly that function's. From it on (`docs/format-5-design.md` §3):
///
/// - every field writes its `rev` and a non-empty `prior`, every history entry its `rev`,
///   and the item a non-empty `removed_history_ids` (`[{ "rev", "removed_at" }]`);
/// - `history`, `prior` and `removed_history_ids` are written newest first by `(stamp,
///   rev)` and then by the rest of the element ([`history_order_key`]), whatever order
///   memory holds them in;
/// - the three names belong to the format: an unknown entry called `rev` or `prior` on a
///   field, or `removed_history_ids` on the item, is not written.
///
/// A field or entry whose `rev` is `None` is written under its derived id ([`Rev::for_value`],
/// [`Rev::for_entry`]), the one [`crate::vault::lineage::enter_format_5`] would have given
/// it, so the payload always decodes at this version. That is a backstop and nothing may
/// rely on it: every item of a version 5 vault carries its ids in memory, which `serialize`
/// asserts in debug builds (here it would be in the way of tools and tests).
pub fn encode_item_plain_for(format_version: u16, item: &Item) -> Zeroizing<Vec<u8>> {
    let ids = format_version >= VALUE_ID_VERSION;
    let history: Vec<&HistoryEntry> = match ids {
        true => newest_first(&item.history, history_order_key),
        false => item.history.iter().collect(),
    };
    // NOTE: the `ciborium::Value` tree built here holds plaintext field values and attachment
    // keys as ordinary `String`s / `Vec<u8>`s and cannot be zeroized; only the encoded output
    // is. Known entries are moved, not cloned, and `encode` allocates once, to keep the number
    // of stray copies minimal.
    let mut known = vec![
        ("title", text(&item.title)),
        (
            "deleted_at",
            item.deleted_at.map_or(Value::Null, Value::from),
        ),
        ("device_id", bytes(item.device_id.as_bytes())),
        ("favorite", Value::Bool(item.favorite)),
        (
            "tags",
            Value::Array(item.tags.iter().map(|t| text(t)).collect()),
        ),
        (
            "fields",
            Value::Array(
                item.fields
                    .iter()
                    .map(|f| field_to_value(f, format_version))
                    .collect(),
            ),
        ),
        (
            "history",
            Value::Array(
                history
                    .into_iter()
                    .map(|h| history_to_value(h, format_version, item.id))
                    .collect(),
            ),
        ),
        (
            "attachments",
            Value::Array(item.attachments.iter().map(attachment_to_value).collect()),
        ),
    ];
    if let Some(icon) = &item.icon {
        known.push(("icon", icon_to_value(icon)));
    }
    if let Some(created_at) = item.created_at {
        known.push(("created_at", Value::from(created_at)));
    }
    for (key, stamp) in [
        ("title_modified_at", item.title_modified_at),
        ("favorite_modified_at", item.favorite_modified_at),
        ("tags_modified_at", item.tags_modified_at),
        ("icon_modified_at", item.icon_modified_at),
    ] {
        if let Some(stamp) = stamp {
            known.push((key, Value::from(stamp)));
        }
    }
    if !item.removed_attachments.is_empty() {
        known.push((
            "removed_attachments",
            Value::Array(
                item.removed_attachments
                    .iter()
                    .map(attachment_tombstone_to_value)
                    .collect(),
            ),
        ));
    }
    if !item.removed_history.is_empty() {
        // The legacy stamps: in memory order below format 5 (as ever), newest first from it.
        let stamps: Vec<&Millis> = match ids {
            true => newest_first(&item.removed_history, |stamp| *stamp),
            false => item.removed_history.iter().collect(),
        };
        let stamps = stamps.into_iter().map(|stamp| Value::from(*stamp));
        known.push(("removed_history", Value::Array(stamps.collect())));
    }
    if !item.removed_fields.is_empty() {
        known.push((
            "removed_fields",
            Value::Array(
                item.removed_fields
                    .iter()
                    .map(field_tombstone_to_value)
                    .collect(),
            ),
        ));
    }
    if ids && !item.removed_history_ids.is_empty() {
        let markers = newest_first(&item.removed_history_ids, |t| (t.removed_at, &t.rev));
        let markers = markers.into_iter().map(history_tombstone_to_value);
        known.push(("removed_history_ids", Value::Array(markers.collect())));
    }
    let reserved: &[&str] = if ids { &["removed_history_ids"] } else { &[] };
    let map = build_map_reserving(known, reserved, &item.extras);
    Zeroizing::new(encode(&canonicalize(map)))
}

/// Decode a decrypted `ItemPlain`; `id` and `modified_at` come from the plaintext record and
/// `format_version` from the file prefix (01 §9 "version 2 and migration"): under version 1
/// a field without an `id` key gets [`Field::derived_id`] (see [`fields_from_value`]), under
/// version 2 every field must carry one. Everything else reads the same under both.
///
/// From [`VALUE_ID_VERSION`] on every field and every history entry must carry `rev`
/// (missing, `null` or not 16 bytes is `Malformed`), and `prior` and `removed_history_ids`
/// are read; a wrong type anywhere inside them is `Malformed`. What is well-typed is then
/// repaired, never refused ([`crate::vault::lineage::normalize`]): stamps past the item's
/// or the field's own are clamped, and `prior`, `history` and the markers come back in
/// their normal form, whatever order or surplus the file holds. Below that version none of the three names is interpreted: on a field and
/// on the item they are unknown keys kept in `extras`, in a history entry they are dropped
/// like every unknown key there. No message carries a byte of a `rev`.
pub fn decode_item_plain(
    plain: &[u8],
    id: Uuid,
    modified_at: Millis,
    format_version: u16,
) -> Result<Item, VaultError> {
    // NOTE: same limitation as `encode_item_plain`: the decoded `Value` tree is not zeroized.
    let mut m = MapReader::sealed("item", decode_exact(plain, "item")?)?;
    // `kind` is deliberately not taken: since 2026-10-30 it is an unknown key that stays in
    // `extras` (whatever its CBOR type) and round-trips verbatim.
    let title = as_text(m.required("title")?, "item.title")?;
    let deleted_at = opt_u64(Some(m.required("deleted_at")?), "item.deleted_at")?;
    let device_id = as_uuid(m.required("device_id")?, "item.device_id")?;
    let favorite = as_bool(m.required("favorite")?, "item.favorite")?;
    let tags = as_array(m.required("tags")?, "item.tags")?
        .into_iter()
        .map(|t| as_text(t, "item.tags[]"))
        .collect::<Result<Vec<_>, _>>()?;
    let fields = fields_from_value(m.required("fields")?, id, format_version)?;
    let history = match m.take("history") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => as_array(v, "item.history")?
            .into_iter()
            .map(|h| history_from_value(h, format_version))
            .collect::<Result<Vec<_>, _>>()?,
    };
    // Optional on read: a v1 writer always emits `[]`, but tolerate a missing or null key.
    let mut attachments = match m.take("attachments") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => as_array(v, "item.attachments")?
            .into_iter()
            .map(attachment_from_value)
            .collect::<Result<Vec<_>, _>>()?,
    };
    // Any order is accepted on read (no format change); in memory the references are kept in
    // the merge's canonical `(added_at, id)` order so a merge never reorders them. A file
    // written before 2026-11-01 may hold another order and is rewritten canonically, without
    // a restamp, by its next save.
    crate::vault::merge::normalize_attachments(&mut attachments);
    let removed_attachments = match m.take("removed_attachments") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => as_array(v, "item.removed_attachments")?
            .into_iter()
            .map(attachment_tombstone_from_value)
            .collect::<Result<Vec<_>, _>>()?,
    };
    let removed_history = match m.take("removed_history") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => as_array(v, "item.removed_history")?
            .into_iter()
            .map(|s| as_u64(s, "item.removed_history[]"))
            .collect::<Result<Vec<_>, _>>()?,
    };
    // Format 5 only; below it the key is not taken and stays in `extras`.
    let removed_history_ids = match format_version >= VALUE_ID_VERSION {
        true => match m.take("removed_history_ids") {
            None | Some(Value::Null) => Vec::new(),
            Some(v) => as_array(v, "item.removed_history_ids")?
                .into_iter()
                .map(history_tombstone_from_value)
                .collect::<Result<Vec<_>, _>>()?,
        },
        false => Vec::new(),
    };
    // Optional (format version 2; a version 1 file never has it, but the key is read under
    // any version): missing or null is "no removals".
    let removed_fields = match m.take("removed_fields") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => as_array(v, "item.removed_fields")?
            .into_iter()
            .map(field_tombstone_from_value)
            .collect::<Result<Vec<_>, _>>()?,
    };
    // Optional (v1.2): missing or null is "no icon"; any other non-map or wrongly typed
    // value is Malformed, like a bad `attachments` entry.
    let icon = match m.take("icon") {
        None | Some(Value::Null) => None,
        Some(v) => Some(icon_from_value(v)?),
    };
    // Optional (v1.3): missing or null is "unknown"; anything but an unsigned integer is
    // Malformed, the same arms as `icon`.
    let created_at = opt_u64(m.take("created_at"), "item.created_at")?;
    // Optional per-attribute stamps (2026-10-31): same arms as `created_at`.
    let title_modified_at = opt_u64(m.take("title_modified_at"), "item.title_modified_at")?;
    let favorite_modified_at =
        opt_u64(m.take("favorite_modified_at"), "item.favorite_modified_at")?;
    let tags_modified_at = opt_u64(m.take("tags_modified_at"), "item.tags_modified_at")?;
    let icon_modified_at = opt_u64(m.take("icon_modified_at"), "item.icon_modified_at")?;
    let mut item = Item {
        id,
        title,
        deleted_at,
        device_id,
        favorite,
        tags,
        icon,
        created_at,
        title_modified_at,
        favorite_modified_at,
        tags_modified_at,
        icon_modified_at,
        fields,
        history,
        attachments,
        removed_attachments,
        removed_history,
        removed_history_ids,
        removed_fields,
        modified_at,
        extras: m.finish()?,
    };
    if format_version >= VALUE_ID_VERSION {
        // Format 5 keeps its invariants by repairing what it reads, not by refusing it
        // (design §6): stamps are clamped and the three lists brought to their normal form.
        crate::vault::lineage::normalize(&mut item);
    }
    Ok(item)
}

/// One entry of the manifest payload (01 §4): what the manifest vouches for about one item
/// record. On disk, by the file's format version:
///
/// - 1 and 2: `[id, modified_at]`;
/// - 3: `[id, modified_at]`, or `[id, modified_at, extras_digest]` for a record with
///   unknown plaintext keys;
/// - 4 ([`RECORD_HASH_VERSION`]): `[id, modified_at, record_hash]`, or `[id, modified_at,
///   record_hash, extras_digest]` for a record with unknown plaintext keys.
///
/// **The three-element entries of versions 3 and 4 look alike** (a 32-byte string in third
/// place: `extras_digest` under 3, `record_hash` under 4). The file's version decides which
/// it is, and nothing else can: the version is in the AAD of every slot, every item record
/// and the manifest itself, so a manifest sealed under one version does not open under the
/// other and a relabelled file opens nothing on any path. No entry is therefore ever read
/// under the wrong rule. [`decode_manifest_for`] takes the version for that reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestEntry {
    pub id: Uuid,
    pub modified_at: Millis,
    /// [`record_hash`] of the record: `Some` in every entry of a file at
    /// [`RECORD_HASH_VERSION`] or later, `None` in every entry below. A record whose stored
    /// bytes hash to anything else is `Tampered(Manifest)` at unlock.
    pub record_hash: Option<[u8; DIGEST_LEN]>,
    /// [`item_record_digest`] of the record's unknown plaintext keys (`ItemRecord::extras`).
    /// `None` on disk means the record has none; the unlock check treats a record with
    /// unknown keys but no digest (or vice versa) as `Tampered(Item(id))` from version 3 on.
    pub extras_digest: Option<[u8; DIGEST_LEN]>,
}

/// Canonical CBOR of the manifest payload: `[[id, modified_at], ...]` in the order given,
/// no hashes or digests (the version 1 and 2 shape; also what version 3 writes for records
/// without unknown keys). Callers must pass pairs sorted by id (01 §4).
pub fn encode_manifest(pairs: &[(Uuid, Millis)]) -> Vec<u8> {
    let entries: Vec<ManifestEntry> = pairs
        .iter()
        .map(|&(id, modified_at)| ManifestEntry {
            id,
            modified_at,
            record_hash: None,
            extras_digest: None,
        })
        .collect();
    encode_manifest_entries(&entries)
}

/// Canonical CBOR of the manifest payload, in the order given: per entry `id`,
/// `modified_at`, then `record_hash` and `extras_digest`, each written only when `Some`.
/// The shape is therefore the caller's: entries must be sorted by id (01 §4) and built for
/// the file's version with [`record_hash`] and [`item_record_digest`], which return `None`
/// exactly where that version has no such element.
pub fn encode_manifest_entries(entries: &[ManifestEntry]) -> Vec<u8> {
    encode(&Value::Array(
        entries.iter().map(manifest_entry_value).collect(),
    ))
}

/// One entry of the manifest payload as [`encode_manifest_entries`] writes it; also what
/// [`FileLen`] measures an entry with.
fn manifest_entry_value(e: &ManifestEntry) -> Value {
    let mut v = vec![bytes(e.id.as_bytes()), Value::from(e.modified_at)];
    v.extend(e.record_hash.iter().map(|h| bytes(h)));
    v.extend(e.extras_digest.iter().map(|d| bytes(d)));
    Value::Array(v)
}

/// Decode a decrypted manifest payload of a file **below [`RECORD_HASH_VERSION`]**,
/// preserving its order. Each entry is `[id, modified_at]` or `[id, modified_at,
/// extras_digest]`; anything else, a fourth element included, is `Malformed`. The rule that
/// versions 1 and 2 never carry the digest is enforced by the unlock check. Use
/// [`decode_manifest_for`] when the file's version is known.
pub fn decode_manifest(plain: &[u8]) -> Result<Vec<ManifestEntry>, VaultError> {
    decode_manifest_shape(plain, false)
}

/// Decode a decrypted manifest payload of a file at `format_version`, preserving its order.
/// From [`RECORD_HASH_VERSION`] on each entry is `[id, modified_at, record_hash]` or `[id,
/// modified_at, record_hash, extras_digest]`; below it the shapes of [`decode_manifest`].
/// An entry of any other shape for that version is `Malformed`: a version 4 entry without a
/// hash, and a four-element entry in a file below 4. A three-element entry is read by the
/// version's own rule (see [`ManifestEntry`] for why that is safe).
pub fn decode_manifest_for(
    format_version: u16,
    plain: &[u8],
) -> Result<Vec<ManifestEntry>, VaultError> {
    decode_manifest_shape(plain, format_version >= RECORD_HASH_VERSION)
}

fn decode_manifest_shape(plain: &[u8], hashed: bool) -> Result<Vec<ManifestEntry>, VaultError> {
    let shape = if hashed {
        "manifest[]: expected [id, modified_at, record_hash(, digest)]"
    } else {
        "manifest[]: expected [id, modified_at(, digest)]"
    };
    as_array(decode_exact(plain, "manifest")?, "manifest")?
        .into_iter()
        .map(|entry| {
            let mut parts = as_array(entry, "manifest[]")?.into_iter();
            let (Some(id), Some(m)) = (parts.next(), parts.next()) else {
                return Err(malformed(shape));
            };
            // Only a version 4 entry has a hash, always, in third place; below that the
            // optional digest is read from the same position as it always was.
            let record_hash = if hashed {
                let h = parts.next().ok_or_else(|| malformed(shape))?;
                Some(as_fixed::<DIGEST_LEN>(h, "manifest[].record_hash")?)
            } else {
                None
            };
            let extras_digest = match (parts.next(), parts.next()) {
                (None, _) => None,
                (Some(d), None) => Some(as_fixed::<DIGEST_LEN>(d, "manifest[].digest")?),
                (Some(_), Some(_)) => return Err(malformed(shape)),
            };
            Ok(ManifestEntry {
                id: as_uuid(id, "manifest[].id")?,
                modified_at: as_u64(m, "manifest[].modified_at")?,
                record_hash,
                extras_digest,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attachment::ATTACHMENT_VERSION;

    fn hex(d: &[u8]) -> String {
        d.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// See `record_hash_known_answer_and_version_gate`; computed with an independent
    /// SHA-256 (Python `hashlib`), not with this crate.
    const RECORD_HASH_VECTOR: &str =
        "7fc530ac2fe3dda47a205903fbe6011938707444372e3e9c5dacfdfa86a7c6f0";

    /// Bug hunt 2026-11-27 N9: the wrong-length error names the real length (`Vec::zeroize`
    /// truncates, so it used to say 0) and never the bytes.
    #[test]
    fn as_key_reports_the_real_length_of_a_wrong_length_key() {
        for len in [0usize, 31, 33, 64] {
            let err = as_key(Value::Bytes(vec![0xAB; len]), "attachment.key").unwrap_err();
            let VaultError::Malformed(msg) = err else {
                panic!("expected Malformed for length {len}");
            };
            assert_eq!(msg, format!("attachment.key: expected 32 bytes, got {len}"));
        }
        let key = as_key(Value::Bytes(vec![0xAB; KEY_LEN]), "attachment.key").unwrap();
        assert_eq!(*key, [0xAB; KEY_LEN]);
    }

    #[test]
    fn canonicalize_sorts_by_encoded_key_bytes() {
        let v = Value::Map(vec![
            (text("created_at"), Value::Null),
            (text("vault_id"), Value::Null),
            (text("slots"), Value::Null),
            (text("kdf"), Value::Null),
            (text("tags"), Value::Null),
            (text("kind"), Value::Null),
        ]);
        let Value::Map(sorted) = canonicalize(v) else {
            panic!()
        };
        let keys: Vec<_> = sorted
            .iter()
            .map(|(k, _)| match k {
                Value::Text(s) => s.as_str(),
                _ => panic!(),
            })
            .collect();
        assert_eq!(
            keys,
            ["kdf", "kind", "tags", "slots", "vault_id", "created_at"]
        );
        assert!(is_canonical(&Value::Map(sorted)));
    }

    /// L-26: "duplicate" is decided on the key as the writer emits it. Two map-valued keys
    /// with the same entries in another order are one key; so are they wrapped in an array
    /// or a tag. Different content stays different, and a scalar is compared as encoded.
    #[test]
    fn duplicate_keys_are_compared_in_canonical_form() {
        let int = |n: i64| Value::Integer(n.into());
        let ab = Value::Map(vec![(text("a"), int(1)), (text("b"), int(2))]);
        let ba = Value::Map(vec![(text("b"), int(2)), (text("a"), int(1))]);
        assert_ne!(encode(&ab), encode(&ba), "different bytes as written");
        assert_eq!(written_key_bytes(&ab), written_key_bytes(&ba));
        let wrap: [fn(Value) -> Value; 3] = [
            |v| v,
            |v| Value::Array(vec![v]),
            |v| Value::Tag(42, Box::new(v)),
        ];
        for w in wrap {
            let dup = Value::Map(vec![(w(ab.clone()), int(1)), (w(ba.clone()), int(2))]);
            for reader in [MapReader::new, MapReader::sealed] {
                let Err(VaultError::Malformed(msg)) = reader("x", dup.clone()).map(|_| ()) else {
                    panic!("accepted two keys the writer would emit as one");
                };
                assert!(msg.starts_with("x: duplicate map key"), "{msg}");
            }
            // What the writer makes of an accepted map is accepted again.
            let other = Value::Map(vec![(text("a"), int(1)), (text("b"), int(3))]);
            let ok = Value::Map(vec![(w(ba.clone()), int(1)), (w(other), int(2))]);
            assert!(MapReader::new("x", ok.clone()).is_ok());
            let rewritten = decode_exact(&encode(&canonicalize(ok)), "x").unwrap();
            assert!(MapReader::new("x", rewritten).is_ok());
        }
        // Not the same key: the map, the array holding it, the tagged one; 1 and "1".
        let distinct = Value::Map(vec![
            (ab.clone(), int(1)),
            (Value::Array(vec![ba.clone()]), int(2)),
            (Value::Tag(42, Box::new(ba)), int(3)),
            (int(1), int(4)),
            (text("1"), int(5)),
        ]);
        assert!(MapReader::new("x", distinct).is_ok());
    }

    /// The pre-scan must find the same extent for every item as the decoder does, in every
    /// spelling: head widths, floats, simple values, definite and indefinite strings,
    /// arrays and maps, tags. One trailing byte after each item shows where each stops.
    #[test]
    fn the_pre_scan_reads_the_same_extents_as_the_decoder() {
        use super::scan::Scanner;
        let valid: &[&[u8]] = &[
            &[0x00],
            &[0x17],
            &[0x18, 0x18],
            &[0x19, 0x01, 0x00],
            &[0x1a, 0x00, 0x01, 0x00, 0x00],
            &[0x1b, 0, 0, 0, 1, 0, 0, 0, 0],
            &[0x20],
            &[0x38, 0xff],
            &[0x3b, 0, 0, 0, 0, 0, 0, 0, 9],
            &[0xf4],
            &[0xf5],
            &[0xf6],
            &[0xf9, 0x3e, 0x00],
            &[0xfa, 0x3f, 0xc0, 0x00, 0x00],
            &[0xfb, 0x3f, 0xf8, 0, 0, 0, 0, 0, 0],
            &[0xfb, 0x7f, 0xf8, 0, 0, 0, 0, 0, 1],
            &[0x40],
            &[0x45, 1, 2, 3, 4, 5],
            &[0x58, 0x02, 9, 9],
            &[0x5f, 0xff],
            &[0x5f, 0x41, 0x01, 0x40, 0x42, 2, 3, 0xff],
            // Not RFC 8949 (a chunk must be definite), but the decoder reads it.
            &[0x5f, 0x5f, 0xff, 0x41, 0x07, 0xff],
            &[0x7f, 0x7f, 0x61, b'a', 0xff, 0xff],
            &[0x60],
            &[0x63, b'a', b'b', b'c'],
            &[0x7f, 0x61, b'a', 0x60, 0x62, b'b', b'c', 0xff],
            &[0x80],
            &[0x83, 0x01, 0x60, 0x80],
            &[0x9f, 0xff],
            &[0x9f, 0x01, 0x9f, 0x02, 0xff, 0xff],
            &[0x98, 0x01, 0x00],
            &[0xa0],
            &[0xa2, 0x01, 0x02, 0x61, b'k', 0xa0],
            &[0xbf, 0xff],
            &[0xbf, 0x01, 0x02, 0x7f, 0x61, b'k', 0xff, 0x9f, 0xff, 0xff],
            &[0xc2, 0x41, 0x00],
            &[0xc2, 0x5f, 0x41, 0x00, 0xff],
            &[0xc3, 0x49, 1, 0, 0, 0, 0, 0, 0, 0, 0],
            &[0xd8, 0x2a, 0x00],
            &[0xd8, 0x2a, 0xc2, 0x80],
            &[0xdb, 0, 0, 0, 0, 0, 0, 0, 42, 0x61, b'x'],
        ];
        for item in valid {
            let mut bytes = item.to_vec();
            bytes.push(0x00);
            let mut reader: &[u8] = &bytes;
            let decoded: Result<Value, _> = ciborium::from_reader(&mut reader);
            assert!(decoded.is_ok(), "{item:02x?}: {:?}", decoded.err());
            assert_eq!(reader.len(), 1, "{item:02x?}: the decoder's extent");
            // An unknown key of a one-entry map: the walk must stop where the map ends.
            let mut map = vec![0xa1];
            map.extend_from_slice(item);
            map.extend_from_slice(&[0xf6, 0x00]);
            let mut scanner = Scanner::new(&map);
            scanner.map(scan::Site::Header, &mut 0).unwrap();
            assert_eq!(
                scanner.pos(),
                map.len() - 1,
                "{item:02x?}: the walk's extent"
            );
            // And as the value of a known key.
            let mut map = vec![0xa1, 0x62, b'c', b't'];
            map.extend_from_slice(item);
            map.push(0x00);
            let mut scanner = Scanner::new(&map);
            scanner.map(scan::Site::Record, &mut 0).unwrap();
            assert_eq!(scanner.pos(), map.len() - 1, "{item:02x?}: known key");
        }
        // Not well-formed for either: reserved head values, a stray break, chunks of the
        // wrong type, a string or container cut short.
        let invalid: &[&[u8]] = &[
            &[0x1c],
            &[0x1f],
            &[0x3f],
            &[0xdf, 0x00],
            &[0xfc],
            &[0xff],
            &[0x5f, 0x61, b'a', 0xff],
            &[0x7f, 0x41, 0x01, 0xff],
            &[0x5f, 0x5f, 0xff],
            &[0x9f, 0x01],
            &[0xbf, 0x01, 0xff],
            &[0x82, 0x01],
            &[0x45, 1, 2],
            &[0x1b, 0, 0],
        ];
        for item in invalid {
            let decoded: Result<Value, _> = ciborium::from_reader(*item);
            assert!(decoded.is_err(), "{item:02x?}: the decoder accepts");
            let mut map = vec![0xa1];
            map.extend_from_slice(item);
            map.push(0xf6);
            let refused = Scanner::new(&map).map(scan::Site::Header, &mut 0);
            assert_eq!(
                refused.unwrap_err(),
                malformed("header: invalid CBOR"),
                "{item:02x?}"
            );
        }
    }

    /// Bug hunt 2026-11-30 F1: the pre-scan and the typed parser must agree on what a known
    /// key is, in every spelling the decoder reads a text string in. For every known name
    /// of every map: each spelling decodes to the name and is exempt once (nothing
    /// counted, but in a record an entry spelled longer than this build writes it, which
    /// is counted as one unknown entry); any two spellings in one map are refused by the
    /// walk, with its own message, and by the typed parser's duplicate check, so the walk
    /// refuses nothing the parser would take; and a key that only resembles the name is
    /// known to neither, counted as an unknown entry and left to the parser.
    #[test]
    fn the_pre_scan_and_the_typed_parser_agree_on_what_a_known_key_is() {
        use super::scan::{Scanner, Site};
        // The names the typed parsers above take from each map.
        let sites: [(Site, &str, &[&str]); 4] = [
            (
                Site::Header,
                "header",
                &[
                    "vault_id",
                    "created_at",
                    "kdf",
                    "slots",
                    "slots_modified_at",
                    "slots_device_id",
                    KEY_EPOCH,
                ],
            ),
            (
                Site::Kdf,
                "header.kdf",
                &["alg", "m_cost", "t_cost", "p_cost", "salt"],
            ),
            (
                Site::Slot,
                "slot",
                &["id", "kind", "nonce", "wrapped_key", "created_at"],
            ),
            (
                Site::Record,
                "record",
                &["t", "id", "modified_at", "nonce", "ct"],
            ),
        ];
        fn spellings(name: &str) -> Vec<Vec<u8>> {
            let (n, b) = (name.len() as u8, name.as_bytes());
            assert!(n < 24);
            let definite = [&[0x60 | n][..], b].concat();
            let per_byte: Vec<u8> = b.iter().flat_map(|c| [0x61, *c]).collect();
            vec![
                definite.clone(),
                [&[0x78, n][..], b].concat(),
                [&[0x79, 0, n][..], b].concat(),
                [&[0x7a, 0, 0, 0, n][..], b].concat(),
                [&[0x7b, 0, 0, 0, 0, 0, 0, 0, n][..], b].concat(),
                [&[0x7f][..], &definite, &[0xff]].concat(),
                [&[0x7f][..], &per_byte, &[0xff]].concat(),
                [&[0x7f, 0x60][..], &definite, &[0x60, 0xff]].concat(),
                [&[0x7f, 0x78, n][..], b, &[0xff]].concat(),
                // Not RFC 8949 (a chunk must be definite), but the decoder reads it.
                [&[0x7f, 0x7f][..], &per_byte, &[0xff, 0xff]].concat(),
            ]
        }
        // The walk over one map: the unknown items it counted, or its refusal.
        let walk = |site: Site, map: &[u8]| {
            let (mut scanner, mut items) = (Scanner::new(map), 0);
            scanner.map(site, &mut items)?;
            assert_eq!(scanner.pos(), map.len());
            Ok::<usize, VaultError>(items)
        };
        let typed = |ctx: &'static str, map: &[u8]| {
            MapReader::new(ctx, decode_exact(map, ctx).unwrap()).map(|_| ())
        };
        for (site, ctx, names) in sites {
            for name in names {
                // A value the walk has nothing to count in: the nested map or array the
                // name stands for, an integer otherwise.
                let value: u8 = match (ctx, *name) {
                    ("header", "kdf") => 0xa0,
                    ("header", "slots") => 0x80,
                    _ => 0x00,
                };
                let entry = |key: &[u8]| [key, &[value]].concat();
                // The longest entry of a record key as this build writes it: the key,
                // and "manifest", 16 bytes, a `u64`, 24 bytes with their heads.
                let longest = match (ctx, *name) {
                    ("record", "t") => 2 + 9,
                    ("record", "id") => 3 + 17,
                    ("record", "modified_at") => 12 + 9,
                    ("record", "nonce") => 6 + 26,
                    _ => usize::MAX,
                };
                let spelled = spellings(name);
                for a in &spelled {
                    let what = format!("{ctx} {name} {a:02x?}");
                    let key: Value = ciborium::from_reader(&a[..]).unwrap();
                    assert_eq!(key, text(name), "{what}");
                    let once = [&[0xa1][..], &entry(a)].concat();
                    let counted = if a.len() + 1 > longest { 2 } else { 0 };
                    assert_eq!(walk(site, &once), Ok(counted), "{what}");
                    assert_eq!(typed(ctx, &once), Ok(()), "{what}");
                    for b in &spelled {
                        let pair = [entry(a), entry(b)].concat();
                        for twice in [
                            [&[0xa2][..], &pair].concat(),
                            [&[0xbf][..], &pair, &[0xff]].concat(),
                        ] {
                            assert_eq!(
                                walk(site, &twice),
                                Err(malformed(format!("{ctx}: duplicate map key {name:?}"))),
                                "{what} + {b:02x?}"
                            );
                            // The typed parser on its own names the decoded key.
                            assert_eq!(
                                typed(ctx, &twice),
                                Err(malformed(format!(
                                    "{ctx}: duplicate map key Text({name:?})"
                                ))),
                                "{what} + {b:02x?}"
                            );
                        }
                    }
                }
                // Not the name for either side: the same letters as a byte string, the
                // name under a tag, a longer name. Counted (key and value), and a pair
                // of them is the typed parser's to refuse.
                let n = name.len() as u8;
                let near: [Vec<u8>; 3] = [
                    [&[0x40 | n][..], name.as_bytes()].concat(),
                    [&[0xc1, 0x60 | n][..], name.as_bytes()].concat(),
                    [&[0x60 | (n + 1)][..], name.as_bytes(), b"x"].concat(),
                ];
                for (i, key) in near.iter().enumerate() {
                    let what = format!("{ctx} {name} near miss {i}");
                    let decoded: Value = ciborium::from_reader(&key[..]).unwrap();
                    assert_ne!(decoded, text(name), "{what}");
                    let once = [&[0xa1][..], &entry(key)].concat();
                    assert_eq!(walk(site, &once), Ok(2 + usize::from(i == 1)), "{what}");
                    assert_eq!(typed(ctx, &once), Ok(()), "{what}");
                    let twice = [&[0xa2][..], &entry(key), &entry(key)].concat();
                    assert!(walk(site, &twice).is_ok(), "{what}");
                    assert!(typed(ctx, &twice).is_err(), "{what}");
                }
            }
        }
    }

    /// Review 2026-11-29: an unknown entry must read back, after this build writes it, as
    /// something this build writes identically. `ciborium` hands back `Tag(2, Bytes)` for
    /// a bignum over an indefinite-length byte string, writes it definite, and reads that
    /// as an integer: such an entry is `Malformed`, as a key, as a value, at any depth,
    /// in a plaintext map and in a decrypted one, and the message names no entry.
    #[test]
    fn an_unknown_entry_that_changes_under_a_rewrite_is_malformed() {
        let int = |n: i64| Value::Integer(n.into());
        let big = |tag: u64, data: &[u8]| Value::Tag(tag, Box::new(bytes(data)));
        // What the decoder yields for `c2 5f 41 00 ff`, and what our writer makes of it.
        let from_file = decode_exact(&[0xc2, 0x5f, 0x41, 0x00, 0xff], "x").unwrap();
        assert_eq!(from_file, big(2, &[0]));
        assert_eq!(encode(&from_file), [0xc2, 0x41, 0x00]);
        assert_eq!(decode_exact(&[0xc2, 0x41, 0x00], "x").unwrap(), int(0));

        let stable: [Value; 6] = [
            int(0),
            text("a"),
            Value::Float(f64::NAN),
            // Past 16 bytes the decoder keeps the tag whatever the string's form.
            big(2, &[1; 17]),
            // 65 bits, no leading zero: a bignum both ways.
            big(2, &[1, 0, 0, 0, 0, 0, 0, 0, 0]),
            Value::Map(vec![(int(2), int(1)), (int(1), Value::Array(vec![]))]),
        ];
        for v in &stable {
            assert!(survives_rewrite(&[(v.clone(), v.clone())]), "{v:?}");
        }
        let unstable: [Value; 5] = [
            big(2, &[0]),
            big(3, &[7]),
            // Leading zero: stripped once the string is definite.
            big(2, &[0, 1, 0, 0, 0, 0, 0, 0, 0, 0]),
            // Sixteen bytes under tag 3: our own output does not even decode.
            big(3, &[0xff; 16]),
            // The same at depth: under a map inside an array.
            Value::Array(vec![Value::Map(vec![(text("k"), big(2, &[5]))])]),
        ];
        for v in &unstable {
            assert!(!survives_rewrite(&[(v.clone(), Value::Null)]), "key {v:?}");
            assert!(!survives_rewrite(&[(text("x"), v.clone())]), "value {v:?}");
            for reader in [MapReader::new, MapReader::sealed] {
                let map = Value::Map(vec![(text("known"), int(1)), (text("x"), v.clone())]);
                let mut m = reader("ctx", map).expect("no duplicate here");
                assert_eq!(m.take("known"), Some(int(1)));
                assert_eq!(
                    m.finish().unwrap_err(),
                    malformed("ctx: an unknown key or value does not read back as written")
                );
            }
        }
        // Only what is preserved is tested: the same value under a known key is the
        // typed parser's business, and a map without leftovers costs nothing.
        let mut m = MapReader::new("ctx", Value::Map(vec![(text("known"), big(2, &[0]))])).unwrap();
        assert_eq!(m.take("known"), Some(big(2, &[0])));
        assert_eq!(m.finish().unwrap(), Vec::new());

        // The review's pair, as bytes: `{0: null, bignum(0) over an indefinite string: null}`.
        let pair = [0xa2, 0x00, 0xf6, 0xc2, 0x5f, 0x41, 0x00, 0xff, 0xf6];
        let m = MapReader::new("header", decode_exact(&pair, "header").unwrap()).unwrap();
        assert!(matches!(m.finish(), Err(VaultError::Malformed(_))));
    }

    /// I-17: a value from the file is quoted at most `MAX_QUOTED_CHARS` characters long,
    /// debug-escaped, with `…` when cut; the formatter is stopped, not run to the end.
    #[test]
    fn quoted_values_are_bounded_and_escaped() {
        assert_eq!(MAX_QUOTED_CHARS, 64);
        assert_eq!(quoted(&"argon2i"), "\"argon2i\"");
        // The quotes count: 62 characters fit whole, 63 are cut.
        let fits = "k".repeat(MAX_QUOTED_CHARS - 2);
        assert_eq!(quoted(&fits), format!("{fits:?}"));
        let cut = quoted(&"k".repeat(MAX_QUOTED_CHARS - 1));
        assert_eq!(cut.chars().count(), MAX_QUOTED_CHARS + 1);
        assert!(cut.ends_with('\u{2026}') && cut.starts_with("\"kkk"));
        // Multi-byte characters are counted as characters and never split.
        let wide = quoted(&"\u{1F511}".repeat(500));
        assert_eq!(wide.chars().count(), MAX_QUOTED_CHARS + 1);
        // Control and format characters arrive escaped, never raw.
        let hostile = quoted(&"a\n\u{1b}[31m\u{202e}\u{0}z");
        assert_eq!(hostile, r#""a\n\u{1b}[31m\u{202e}\0z""#);
        // A huge CBOR value as a key: megabytes in, one line out.
        let big = Value::Map(
            (0..50_000)
                .map(|i| (Value::Integer(i.into()), Value::Bytes(vec![0xEE; 32])))
                .collect(),
        );
        let dup = Value::Map(vec![(big.clone(), Value::Null), (big, Value::Null)]);
        let Err(VaultError::Malformed(msg)) = MapReader::new("header", dup).map(|_| ()) else {
            panic!("duplicate accepted");
        };
        assert!(msg.starts_with("header: duplicate map key Map([(Integer("));
        assert_eq!(
            msg.chars().count(),
            "header: duplicate map key ".len() + MAX_QUOTED_CHARS + 1
        );
    }

    /// A `Malformed` text never carries decrypted content: a duplicate key inside an item
    /// payload (or any map inside it) is reported without the key.
    #[test]
    fn a_duplicate_key_in_a_decrypted_map_is_not_quoted() {
        let secret = "hunter2-do-not-print";
        let dup = |known: Vec<(Value, Value)>| {
            let mut entries = known;
            entries.push((text(secret), Value::Null));
            entries.push((text(secret), Value::Null));
            Value::Map(entries)
        };
        let id = Uuid::from_u128(7);
        let plain = encode(&dup(Vec::new()));
        let err = decode_item_plain(&plain, id, 1, FORMAT_VERSION).unwrap_err();
        assert_eq!(err, malformed("item: duplicate map key"));
        type Decode = fn(Value) -> Result<(), VaultError>;
        let inner: [(&str, Decode); 6] = [
            ("field", |v| field_from_value(v, FORMAT_VERSION).map(|_| ())),
            ("history", |v| {
                history_from_value(v, FORMAT_VERSION).map(|_| ())
            }),
            ("attachment", |v| attachment_from_value(v).map(|_| ())),
            ("icon", |v| icon_from_value(v).map(|_| ())),
            ("removed_field", |v| {
                field_tombstone_from_value(v).map(|_| ())
            }),
            ("removed_attachment", |v| {
                attachment_tombstone_from_value(v).map(|_| ())
            }),
        ];
        for (ctx, decode) in inner {
            let err = decode(dup(Vec::new())).unwrap_err();
            assert_eq!(err, malformed(format!("{ctx}: duplicate map key")));
            assert!(!err.to_string().contains(secret));
        }
    }

    #[test]
    fn decode_exact_rejects_trailing_and_duplicates() {
        let mut b = encode(&Value::Integer(1.into()));
        b.push(0);
        assert!(matches!(
            decode_exact(&b, "x"),
            Err(VaultError::Malformed(_))
        ));
        let dup = Value::Map(vec![(text("a"), Value::Null), (text("a"), Value::Null)]);
        assert!(MapReader::new("x", dup).is_err());
    }

    /// Versions 1 and 2 `header_digest` input: exactly {kdf, slots, slots_modified_at[,
    /// slots_device_id]}, canonical, hashed with SHA-256; none without the stamp.
    #[test]
    fn header_digest_known_answer() {
        let slot = KeySlot {
            id: Uuid::from_u128(0x22),
            kind: SlotKind::Password,
            nonce: [7; NONCE_LEN],
            wrapped_key: [9; WRAPPED_KEY_LEN],
            created_at: 5,
            extras: vec![(text("x"), Value::Bool(true))],
        };
        let mut header = Header {
            format_version: 2,
            vault_id: Uuid::from_u128(0x11),
            created_at: 1,
            kdf: KdfParams {
                m_cost_kib: 8192,
                t_cost: 1,
                p_cost: 1,
                salt: [3; 32],
            },
            kdf_extras: vec![(text("x_kdf"), Value::Integer(1.into()))],
            slots: vec![
                Slot::Key(slot),
                Slot::Opaque(OpaqueSlot::new(Uuid::from_u128(0x33), "future", vec![]).unwrap()),
            ],
            slots_modified_at: None,
            slots_device_id: None,
            key_epoch: 0,
            extras: vec![(text("x_header"), Value::Null)],
        };
        assert_eq!(header.digest(), None, "no stamp, no digest");

        header.slots_modified_at = Some(1_700_000_000_000);
        let Value::Map(full) = canonicalize(header.to_value()) else {
            panic!()
        };
        let pick = |keys: &[&str]| {
            Value::Map(
                full.iter()
                    .filter(|(k, _)| matches!(k, Value::Text(s) if keys.contains(&s.as_str())))
                    .cloned()
                    .collect(),
            )
        };
        let expected = |v: Value| -> [u8; HEADER_DIGEST_LEN] {
            Sha256::digest(encode(&canonicalize(v))).into()
        };
        assert_eq!(
            header.digest().unwrap(),
            expected(pick(&["kdf", "slots", "slots_modified_at"])),
            "device id key absent when None"
        );
        assert_ne!(
            header.digest().unwrap(),
            expected(pick(&["kdf", "slots", "slots_modified_at", "vault_id"])),
            "vault_id, created_at and header extras are not part of the digest"
        );

        header.slots_device_id = Some(Uuid::from_u128(0x44));
        let Value::Map(full) = canonicalize(header.to_value()) else {
            panic!()
        };
        let digest_with_id = header.digest().unwrap();
        // Pinned vector (derived once, 2026-11-27): the v2 digest of exactly this header.
        // Every stamped v1/v2 file's manifest AAD depends on this value, so a change to the
        // canonicaliser, the slot/kdf encoding or the digest input would make every such
        // file `Tampered(Manifest)`; this assertion turns that into a test failure first.
        assert_eq!(
            hex(&digest_with_id),
            "5d9c9a97183bed1d72dc62c2c1d0ed29c7eb7b6084f6d757201dfd7d0186f94f",
            "v2 header_digest known-answer vector moved"
        );
        assert_eq!(
            digest_with_id,
            expected(Value::Map(
                full.iter()
                    .filter(|(k, _)| matches!(k, Value::Text(s) if ["kdf", "slots", "slots_modified_at", "slots_device_id"].contains(&s.as_str())))
                    .cloned()
                    .collect()
            ))
        );
        // Every bound input moves the digest.
        let mut h = header.clone();
        h.slots_modified_at = Some(1_700_000_000_001);
        assert_ne!(h.digest().unwrap(), digest_with_id);
        let mut h = header.clone();
        h.kdf.t_cost = 2;
        assert_ne!(h.digest().unwrap(), digest_with_id);
        let mut h = header.clone();
        h.slots.swap(0, 1);
        assert_ne!(h.digest().unwrap(), digest_with_id, "slot order is bound");
        let mut h = header.clone();
        h.extras.clear();
        assert_eq!(h.digest().unwrap(), digest_with_id, "header extras are not");
        let mut h = header.clone();
        h.created_at = 2;
        assert_eq!(
            h.digest().unwrap(),
            digest_with_id,
            "created_at is not (v2)"
        );
        let mut h = header.clone();
        h.format_version = 1;
        assert_eq!(
            h.digest().unwrap(),
            digest_with_id,
            "same rule for v1 and v2"
        );
    }

    /// Version 3 `header_digest`: SHA-256 of the whole canonical header map (the exact
    /// bytes `to_bytes` writes), stamp or no stamp, and every key moves it.
    #[test]
    fn header_digest_v3_covers_the_whole_header() {
        assert_eq!(PLAINTEXT_BINDING_VERSION, 3);
        let header = Header {
            format_version: 3,
            vault_id: Uuid::from_u128(0x11),
            created_at: 1,
            kdf: KdfParams {
                m_cost_kib: 8192,
                t_cost: 1,
                p_cost: 1,
                salt: [3; 32],
            },
            kdf_extras: vec![(text("x_kdf"), Value::Integer(1.into()))],
            slots: vec![Slot::Key(KeySlot {
                id: Uuid::from_u128(0x22),
                kind: SlotKind::Password,
                nonce: [7; NONCE_LEN],
                wrapped_key: [9; WRAPPED_KEY_LEN],
                created_at: 5,
                extras: Vec::new(),
            })],
            slots_modified_at: None,
            slots_device_id: None,
            key_epoch: 0,
            extras: vec![(text("x_header"), Value::Null)],
        };
        let unstamped = header.digest().expect("v3: digest even without a stamp");
        let expected: [u8; DIGEST_LEN] = Sha256::digest(header.to_bytes()).into();
        assert_eq!(
            unstamped, expected,
            "digest == SHA-256(canonical re-encoding of the header map)"
        );
        // Pinned vector (derived once, 2026-11-27): the v3 digest of exactly this header;
        // same rationale as the v2 vector in `header_digest_known_answer`.
        assert_eq!(
            hex(&unstamped),
            "a8d81ca138e2b49fb6018ca62e8f294b1549965872ada441f99bb78c5bc3f73f",
            "v3 header_digest known-answer vector moved"
        );
        assert!(is_canonical(
            &decode_exact(&header.to_bytes(), "h").unwrap()
        ));

        let moved = |f: &dyn Fn(&mut Header)| {
            let mut h = header.clone();
            f(&mut h);
            let d = h.digest().unwrap();
            let raw: [u8; DIGEST_LEN] = Sha256::digest(h.to_bytes()).into();
            assert_eq!(d, raw);
            d
        };
        let all = [
            moved(&|h| h.created_at = 2),
            moved(&|h| h.vault_id = Uuid::from_u128(0x12)),
            moved(&|h| h.extras.clear()),
            moved(&|h| h.extras.push((text("x_other"), Value::Bool(true)))),
            moved(&|h| h.kdf_extras.clear()),
            moved(&|h| h.kdf.t_cost = 2),
            moved(&|h| h.slots_modified_at = Some(1)),
            moved(&|h| h.slots_device_id = Some(Uuid::nil())),
            moved(&|h| {
                h.slots.push(Slot::Opaque(
                    OpaqueSlot::new(Uuid::from_u128(0x33), "future", vec![]).unwrap(),
                ));
            }),
            moved(&|h| h.slots[0].as_key_mut().unwrap().created_at = 6),
        ];
        for (i, d) in all.iter().enumerate() {
            assert_ne!(*d, unstamped, "edit {i} moves the digest");
            assert!(all[..i].iter().all(|e| e != d), "edit {i} is distinct");
        }
        // The version itself is not in the map, so the same header at version 2 (stamped)
        // digests under the v1.1 rule instead: a different input, a different value.
        let mut v2 = header.clone();
        v2.format_version = 2;
        v2.slots_modified_at = Some(1);
        let mut v3 = header.clone();
        v3.slots_modified_at = Some(1);
        assert_ne!(v2.digest().unwrap(), v3.digest().unwrap());
    }

    /// `key_epoch` (01 §2): read and written from version 4 on, 0 as absent; below that
    /// the field is never written and a key of that name stays an unknown key. The version
    /// 4 digest covers it.
    #[test]
    fn key_epoch_is_a_header_key_from_version_4_only() {
        assert_eq!(KEY_EPOCH_VERSION, 4);
        let header = |format_version: u16, key_epoch: u64, extras: Extras| Header {
            format_version,
            vault_id: Uuid::from_u128(0x11),
            created_at: 1,
            kdf: KdfParams {
                m_cost_kib: 8192,
                t_cost: 1,
                p_cost: 1,
                salt: [3; 32],
            },
            kdf_extras: Vec::new(),
            slots: vec![Slot::Key(KeySlot {
                id: Uuid::from_u128(0x22),
                kind: SlotKind::Password,
                nonce: [7; NONCE_LEN],
                wrapped_key: [9; WRAPPED_KEY_LEN],
                created_at: 5,
                extras: Vec::new(),
            })],
            slots_modified_at: Some(9),
            slots_device_id: None,
            key_epoch,
            extras,
        };
        let has_key = |h: &Header| h.to_bytes().windows(10).any(|w| w == b"ikey_epoch");
        let reread = |h: &Header| Header::from_bytes(&h.to_bytes(), h.format_version).unwrap();

        // Version 4: written when not 0, read back, and a different epoch is a different
        // digest; 0 is absent.
        let zero = header(4, 0, Vec::new());
        let seven = header(4, 7, Vec::new());
        assert!(!has_key(&zero) && has_key(&seven));
        assert_eq!(reread(&zero), zero);
        assert_eq!(reread(&seven), seven);
        assert_eq!(reread(&header(4, u64::MAX, Vec::new())).key_epoch, u64::MAX);
        assert_ne!(zero.digest(), seven.digest());
        assert_ne!(seven.digest(), header(4, 8, Vec::new()).digest());

        // Below 4: the field is never written, whatever it holds.
        for v in [1, 2, 3] {
            let h = header(v, 7, Vec::new());
            assert!(!has_key(&h), "version {v}");
            assert_eq!(h.to_bytes(), header(v, 0, Vec::new()).to_bytes());
            assert_eq!(reread(&h).key_epoch, 0);
        }
        // Below 4 a key of that name is an unknown key: kept as it is, never read.
        let unknown = vec![(text(KEY_EPOCH), Value::Integer(7.into()))];
        for v in [1, 2, 3] {
            let h = reread(&header(v, 0, unknown.clone()));
            assert_eq!((h.key_epoch, &h.extras), (0, &unknown), "version {v}");
        }
        // At 4 the same bytes are the known key; an unknown entry of that name is never
        // written, with or without a count beside it.
        let as_v4 = Header::from_bytes(&header(3, 0, unknown.clone()).to_bytes(), 4).unwrap();
        assert_eq!((as_v4.key_epoch, as_v4.extras.len()), (7, 0));
        assert_eq!(
            header(4, 0, unknown.clone()).to_bytes(),
            zero.to_bytes(),
            "not emitted while the epoch is 0"
        );
        assert_eq!(header(4, 7, unknown).to_bytes(), seven.to_bytes());
        // An explicit 0 and a non-integer are structural damage at version 4.
        for bad in [Value::Integer(0.into()), Value::Null, text("1")] {
            let bytes = header(3, 0, vec![(text(KEY_EPOCH), bad)]).to_bytes();
            assert!(matches!(
                Header::from_bytes(&bytes, 4),
                Err(VaultError::Malformed(_))
            ));
            assert!(Header::from_bytes(&bytes, 3).is_ok());
        }
    }

    /// The largest header this build can write from the keys it knows: [`MAX_SLOTS`] slots
    /// of a known kind and every known key at its widest encoding. That is the most a
    /// vault holds whose file carried nothing unknown, or whose unknown content the unlock
    /// dropped (a never-stamped file below version 3), whatever is done to it afterwards.
    #[test]
    fn the_largest_header_of_known_keys_is_far_below_the_length_cap() {
        let slot = |i: u128| {
            Slot::Key(KeySlot {
                id: Uuid::from_u128(i),
                kind: SlotKind::Password, // 8 characters, like "recovery": the longest
                nonce: [7; NONCE_LEN],
                wrapped_key: [9; WRAPPED_KEY_LEN],
                created_at: u64::MAX,
                extras: Vec::new(),
            })
        };
        let header = Header {
            format_version: FORMAT_VERSION,
            vault_id: Uuid::from_u128(0x11),
            created_at: u64::MAX,
            kdf: KdfParams {
                m_cost_kib: u32::MAX,
                t_cost: u32::MAX,
                p_cost: u32::MAX,
                salt: [3; 32],
            },
            kdf_extras: Vec::new(),
            slots: (0..MAX_SLOTS as u128).map(slot).collect(),
            slots_modified_at: Some(u64::MAX),
            slots_device_id: Some(Uuid::from_u128(0x22)),
            key_epoch: u64::MAX,
            extras: Vec::new(),
        };
        let one_slot = encode(&canonicalize(slot(0).to_value())).len();
        assert_eq!(one_slot, 149);
        let len = header.to_bytes().len();
        assert_eq!(
            len, 38_372,
            "256 slots of 149 bytes and 228 bytes of the rest"
        );
        assert!(len * 27 < MAX_HEADER_LEN);

        // The room every header keeps for known keys ([`HEADER_KNOWN_RESERVE`]) holds all
        // of this, also with every one of its 258 maps and arrays (the header, `kdf`, the
        // `slots` array and 256 slots; one or three bytes of head above) given the widest
        // head there is, nine bytes, as when thousands of unknown entries sit beside the
        // known ones.
        assert_eq!(HEADER_KNOWN_RESERVE, 65_536);
        assert_eq!(MAX_HEADER_FOREIGN_BYTES, 983_040);
        let heads_here = 1 + 1 + 3 + MAX_SLOTS; // header, kdf, slots array, each slot
        let widest_heads = (3 + MAX_SLOTS) * 9;
        assert_eq!(len - heads_here + widest_heads, MAX_HEADER_KNOWN_BYTES);
        // And the pre-scan counts none of it: every known key at its widest is a known
        // key at a known size. (The scan's table of sizes is tied to the writer here.)
        let foreign = |bytes: &[u8]| scan::header_foreign_bytes(bytes, &mut 0).unwrap();
        assert_eq!(foreign(&header.to_bytes()), 0);
        // One byte wider than this build writes it, and the entry counts in full: a
        // slot kind of nine characters (so an unknown kind), entry of 5 + 10 bytes.
        let mut wider = header.clone();
        wider.slots[0] =
            Slot::Opaque(OpaqueSlot::new(Uuid::from_u128(0), "passwords", Vec::new()).unwrap());
        assert_eq!(foreign(&wider.to_bytes()), 15);
        // An unknown entry counts with its key; one inside `kdf` and one in a slot too.
        let mut unknown = header.clone();
        unknown.extras = vec![(text("x"), bytes(&[0; 100]))];
        unknown.kdf_extras = vec![(text("y"), Value::Null)];
        unknown.slots[7].as_key_mut().unwrap().extras = vec![(text("zz"), Value::Bool(true))];
        assert_eq!(
            foreign(&unknown.to_bytes()),
            (2 + 2 + 100) + (2 + 1) + (3 + 1)
        );

        // One more slot is a header this build refuses, by count, long before length.
        let mut over = header.clone();
        // (With KDF costs the parser accepts: the widest ones above are past its range.)
        over.kdf = KdfParams {
            m_cost_kib: 8192,
            t_cost: 1,
            p_cost: 1,
            salt: [3; 32],
        };
        over.slots.push(slot(MAX_SLOTS as u128));
        let value = decode_exact(&over.to_bytes(), "h").unwrap();
        assert!(matches!(
            Header::from_value(value, FORMAT_VERSION),
            Err(VaultError::Malformed(m)) if m == "header.slots: more than 256 slots"
        ));
        assert!(Header::from_bytes(&over.to_bytes(), FORMAT_VERSION).is_err());
    }

    /// What the pre-scan charges for unknown bytes never grows when this build writes the
    /// header back. The one thing a canonical rewrite makes longer is an indefinite-length
    /// array or map of 256 elements or more (two bytes of framing become a three- or
    /// five-byte head), so the walk charges that gain up front.
    #[test]
    fn the_unknown_byte_count_of_a_header_does_not_grow_by_a_rewrite() {
        let header = Header {
            format_version: 3,
            vault_id: Uuid::from_u128(0x11),
            created_at: 1,
            kdf: KdfParams {
                m_cost_kib: 8192,
                t_cost: 1,
                p_cost: 1,
                salt: [3; 32],
            },
            kdf_extras: Vec::new(),
            slots: vec![Slot::Key(KeySlot {
                id: Uuid::from_u128(0x22),
                kind: SlotKind::Password,
                nonce: [7; NONCE_LEN],
                wrapped_key: [9; WRAPPED_KEY_LEN],
                created_at: 5,
                extras: Vec::new(),
            })],
            slots_modified_at: Some(9),
            slots_device_id: None,
            key_epoch: 0,
            extras: Vec::new(),
        };
        let foreign = |bytes: &[u8]| scan::header_foreign_bytes(bytes, &mut 0).unwrap();
        let clean = header.to_bytes();
        assert_eq!(clean[0], 0xa5, "a map of five entries");
        assert_eq!(foreign(&clean), 0);
        // One more entry, appended by hand: "x" -> an array of `n` zeros in
        // indefinite-length spelling, 2 + (1 + n + 1) bytes.
        for (n, gain) in [(0usize, 0usize), (23, 0), (255, 0), (256, 1), (2_000, 1)] {
            let mut spelled = clean.clone();
            spelled[0] += 1;
            spelled.extend_from_slice(&[0x61, b'x', 0x9f]);
            spelled.extend(std::iter::repeat_n(0u8, n));
            spelled.push(0xff);
            let charged = foreign(&spelled);
            assert_eq!(charged, 2 + n + 2 + gain, "{n} elements");
            let rewritten = Header::from_bytes(&spelled, 3).unwrap().to_bytes();
            assert!(foreign(&rewritten) <= charged, "{n} elements");
            assert!(
                rewritten.len() - clean.len() <= charged,
                "{n}: the rewrite is no longer than what was charged"
            );
            if n >= 256 {
                assert_eq!(rewritten.len() - clean.len(), charged, "{n}: exactly");
            }
        }
    }

    /// `extras_digest`: SHA-256 of the canonical map; order-insensitive; the empty map is
    /// `0xa0`. `item_record_digest` is absent for no extras or below version 3;
    /// `manifest_record_digest` is present under version 3 even for no extras.
    #[test]
    fn extras_digest_known_answers_and_version_gates() {
        let empty: [u8; DIGEST_LEN] = Sha256::digest([0xa0u8]).into();
        assert_eq!(extras_digest(&Vec::new()), empty);
        let a = vec![
            (text("b"), Value::Integer(1.into())),
            (text("a"), Value::Null),
        ];
        let b = vec![
            (text("a"), Value::Null),
            (text("b"), Value::Integer(1.into())),
        ];
        assert_eq!(extras_digest(&a), extras_digest(&b), "canonical order");
        assert_ne!(extras_digest(&a), empty);
        let mut c = a.clone();
        c[0].1 = Value::Integer(2.into());
        assert_ne!(extras_digest(&c), extras_digest(&a), "values are bound");
        let input = encode(&canonicalize(Value::Map(a.clone())));
        assert_eq!(extras_digest(&a), <[u8; 32]>::from(Sha256::digest(&input)));

        for v in [1, 2] {
            assert_eq!(item_record_digest(v, &a), None);
            assert_eq!(manifest_record_digest(v, &a), None);
            assert_eq!(manifest_record_digest(v, &Vec::new()), None);
        }
        assert_eq!(
            item_record_digest(3, &Vec::new()),
            None,
            "absence means none"
        );
        assert_eq!(item_record_digest(3, &a), Some(extras_digest(&a)));
        assert_eq!(manifest_record_digest(3, &Vec::new()), Some(empty));
        assert_eq!(manifest_record_digest(3, &a), Some(extras_digest(&a)));
        assert_eq!(item_record_digest(4, &a), Some(extras_digest(&a)), "and up");
    }

    #[test]
    fn manifest_roundtrip() {
        let pairs = vec![(Uuid::from_u128(1), 5u64), (Uuid::from_u128(2), 7)];
        let plain = encode_manifest(&pairs);
        let decoded = decode_manifest(&plain).unwrap();
        assert_eq!(
            decoded
                .iter()
                .map(|e| (e.id, e.modified_at))
                .collect::<Vec<_>>(),
            pairs
        );
        assert!(decoded.iter().all(|e| e.extras_digest.is_none()));
        assert!(decoded.iter().all(|e| e.record_hash.is_none()));
        // Three-element entries: the digest is written only when Some, so the bytes of a
        // digest-less entry are exactly the two-element bytes.
        let entries = vec![
            ManifestEntry {
                id: Uuid::from_u128(1),
                modified_at: 5,
                record_hash: None,
                extras_digest: Some([0xAB; DIGEST_LEN]),
            },
            ManifestEntry {
                id: Uuid::from_u128(2),
                modified_at: 7,
                record_hash: None,
                extras_digest: None,
            },
        ];
        let mixed = encode_manifest_entries(&entries);
        assert_eq!(decode_manifest(&mixed).unwrap(), entries);
        assert_eq!(
            encode_manifest_entries(&entries[1..]),
            encode_manifest(&pairs[1..])
        );
        assert_eq!(mixed.len(), plain.len() + 2 + DIGEST_LEN);
        // A digest of the wrong length, or a fourth element, is structural damage.
        let bad = Value::Array(vec![Value::Array(vec![
            bytes(&[1; 16]),
            Value::from(5u64),
            bytes(&[0; 31]),
        ])]);
        assert!(matches!(
            decode_manifest(&encode(&bad)),
            Err(VaultError::Malformed(_))
        ));
        let four = Value::Array(vec![Value::Array(vec![
            bytes(&[1; 16]),
            Value::from(5u64),
            bytes(&[0; 32]),
            Value::Null,
        ])]);
        assert!(matches!(
            decode_manifest(&encode(&four)),
            Err(VaultError::Malformed(_))
        ));
    }

    /// `record_hash`: SHA-256 of the nonce followed by the ciphertext, from version 4 on.
    #[test]
    fn record_hash_known_answer_and_version_gate() {
        assert_eq!(RECORD_HASH_VERSION, 4);
        let (nonce, ct) = ([0x11u8; NONCE_LEN], [0x22u8; 40]);
        for v in [1, 2, 3] {
            assert_eq!(record_hash(v, &nonce, &ct), None);
        }
        let mut input = nonce.to_vec();
        input.extend_from_slice(&ct);
        let expected: [u8; DIGEST_LEN] = Sha256::digest(&input).into();
        assert_eq!(record_hash(4, &nonce, &ct), Some(expected));
        assert_eq!(record_hash(5, &nonce, &ct), Some(expected), "and up");
        // Pinned vector (derived once, 2026-11-29): SHA-256(24 x 0x11 || 40 x 0x22).
        assert_eq!(hex(&expected), RECORD_HASH_VECTOR);
        // Every input byte counts, and the boundary between the two is fixed by the
        // nonce's length (a byte cannot move from one to the other).
        let mut other = nonce;
        other[23] ^= 1;
        assert_ne!(record_hash(4, &other, &ct), Some(expected));
        assert_ne!(record_hash(4, &nonce, &ct[..39]), Some(expected));
    }

    /// The manifest entry shapes by version (01 §4): what each decoder accepts, what it
    /// refuses, and that a three-element entry is read by the version's own rule.
    /// [`head_len`] is the head `ciborium` writes, on both sides of every point where it
    /// grows, for each major type the writer uses.
    #[test]
    fn head_len_is_the_head_the_encoder_writes() {
        let edges = [
            0u64,
            1,
            23,
            24,
            255,
            256,
            65_535,
            65_536,
            u32::MAX as u64,
            u32::MAX as u64 + 1,
            u64::MAX,
        ];
        let lens: Vec<usize> = edges.iter().map(|n| head_len(*n)).collect();
        assert_eq!(lens, [1, 1, 1, 2, 2, 3, 3, 5, 5, 9, 9]);
        for n in edges {
            assert_eq!(encode(&Value::from(n)).len(), head_len(n), "integer {n}");
        }
        for n in [0usize, 23, 24, 255, 256, 65_535, 65_536] {
            let head = head_len_of(n);
            assert_eq!(encode(&bytes(&vec![0; n])).len(), head + n, "bytes {n}");
            assert_eq!(encode(&text(&"t".repeat(n))).len(), head + n, "text {n}");
            let array = Value::Array(vec![Value::Null; n]);
            assert_eq!(encode(&array).len(), head + n, "array {n}");
            let map = Value::Map((0..n).map(|_| (Value::Null, Value::Null)).collect());
            assert_eq!(encode(&map).len(), head + 2 * n, "map {n}");
        }
    }

    /// [`FileLen`] against [`VaultFile::to_bytes`] and [`encode_manifest_entries`], with
    /// ciphertexts that are only lengths: every version's entry shape, records with and
    /// without unknown keys, stamps of every integer width, ciphertexts of 16 to 65 536
    /// bytes, and item counts on both sides of the 1-, 2- and 4-byte array heads of the
    /// body (items + 1) and of the manifest payload. No key, no cipher: this is the
    /// arithmetic that `FileLen` states a second time, held against the writer.
    #[test]
    fn file_len_is_the_length_of_the_file_across_every_head() {
        let header = |format_version: u16| Header {
            format_version,
            vault_id: Uuid::from_u128(0x11),
            created_at: 1,
            kdf: KdfParams {
                m_cost_kib: 8192,
                t_cost: 1,
                p_cost: 1,
                salt: [3; 32],
            },
            kdf_extras: Vec::new(),
            slots: vec![Slot::Key(KeySlot {
                id: Uuid::from_u128(0x22),
                kind: SlotKind::Password,
                nonce: [7; NONCE_LEN],
                wrapped_key: [9; WRAPPED_KEY_LEN],
                created_at: 5,
                extras: Vec::new(),
            })],
            slots_modified_at: Some(9),
            slots_device_id: None,
            key_epoch: 0,
            extras: vec![(text("zz-header"), Value::from(1u64))],
        };
        let stamps = [0u64, 23, 24, 255, 256, 65_535, 65_536, 1 << 32, u64::MAX];
        // Plaintext lengths whose ciphertexts are 16, 23, 24, 255, 256 bytes.
        let short = [0usize, 7, 8, 239, 240];
        let check = |version: u16, count: usize, plains: &[usize], manifest_extras: Extras| {
            let header = header(version);
            let mut len = FileLen::new(&header);
            let mut items = Vec::with_capacity(count);
            let mut entries = Vec::with_capacity(count);
            for i in 0..count {
                let id = Uuid::from_u128(i as u128);
                let modified_at = stamps[i % stamps.len()];
                let plain_len = plains[i % plains.len()];
                // Every fifth record has unknown keys, one of them under a known name,
                // which the writer drops.
                let extras: Extras = match i % 5 {
                    0 => vec![
                        (text("zz-record"), bytes(&[1; 40])),
                        (text("ct"), Value::from(7u64)),
                    ],
                    _ => Vec::new(),
                };
                len.item(id, modified_at, &extras, plain_len);
                let record = ItemRecord {
                    id,
                    modified_at,
                    nonce: [0; NONCE_LEN],
                    ct: vec![0; plain_len + TAG_LEN],
                    extras,
                };
                entries.push(ManifestEntry {
                    id,
                    modified_at,
                    record_hash: record_hash(version, &record.nonce, &record.ct),
                    extras_digest: item_record_digest(version, &record.extras),
                });
                items.push(record);
            }
            let manifest = ManifestRecord {
                nonce: [0; NONCE_LEN],
                ct: vec![0; encode_manifest_entries(&entries).len() + TAG_LEN],
                extras: manifest_extras.clone(),
            };
            let file = VaultFile {
                header,
                items,
                manifest,
            };
            let what = format!("version {version}, {count} items");
            assert_eq!(
                len.finish(&manifest_extras),
                file.to_bytes().len(),
                "{what}"
            );
        };
        for version in MIN_FORMAT_VERSION..=FORMAT_VERSION {
            for count in [0, 1, 4, 5, 22, 23, 24, 25, 254, 255, 256, 257, 1_100, 2_500] {
                check(version, count, &short, Vec::new());
                check(
                    version,
                    count,
                    &short,
                    vec![(text("zz-manifest"), Value::Array(vec![Value::Null; 30]))],
                );
            }
            // Item ciphertexts of exactly 65 535 and 65 536 bytes.
            check(version, 6, &[65_519, 65_520, 65_521], Vec::new());
        }
        // The four-byte heads: the body array at 65 535 items, the payload at 65 536.
        for count in [65_534, 65_535, 65_536] {
            check(FORMAT_VERSION, count, &[0, 8], Vec::new());
        }
    }

    #[test]
    fn manifest_entry_shapes_by_version() {
        let (hash, digest) = ([0xA1; DIGEST_LEN], [0xB2; DIGEST_LEN]);
        let entry = |record_hash, extras_digest| ManifestEntry {
            id: Uuid::from_u128(1),
            modified_at: 5,
            record_hash,
            extras_digest,
        };
        let two = encode_manifest_entries(&[entry(None, None)]);
        let three_v3 = encode_manifest_entries(&[entry(None, Some(digest))]);
        let three_v4 = encode_manifest_entries(&[entry(Some(hash), None)]);
        let four = encode_manifest_entries(&[entry(Some(hash), Some(digest))]);
        assert_eq!(three_v4.len(), three_v3.len(), "the two look alike");

        // Version 4: three or four elements, nothing else.
        assert_eq!(
            decode_manifest_for(4, &three_v4).unwrap(),
            [entry(Some(hash), None)]
        );
        assert_eq!(
            decode_manifest_for(4, &four).unwrap(),
            [entry(Some(hash), Some(digest))]
        );
        assert!(matches!(
            decode_manifest_for(4, &two),
            Err(VaultError::Malformed(_))
        ));
        // Below 4: two or three elements, and the third is the digest of the unknown keys.
        for v in [1, 2, 3] {
            assert_eq!(decode_manifest_for(v, &two).unwrap(), [entry(None, None)]);
            assert_eq!(
                decode_manifest_for(v, &three_v3).unwrap(),
                [entry(None, Some(digest))]
            );
            assert!(matches!(
                decode_manifest_for(v, &four),
                Err(VaultError::Malformed(_))
            ));
        }
        // The same three-element bytes under the other version's rule: the 32 bytes land
        // in the other field. Only the file's version, which every AAD binds, tells them
        // apart (`tests/v4_binding.rs` shows a relabelled file opens nothing).
        assert_eq!(
            decode_manifest_for(3, &three_v4).unwrap(),
            [entry(None, Some(hash))]
        );
        assert_eq!(
            decode_manifest_for(4, &three_v3).unwrap(),
            [entry(Some(digest), None)]
        );
        // Wrong lengths and a fifth element are structural damage under version 4 too.
        let raw = |parts: Vec<Value>| encode(&Value::Array(vec![Value::Array(parts)]));
        let (id, at) = (bytes(&[1; 16]), Value::from(5u64));
        for bad in [
            raw(vec![id.clone(), at.clone(), bytes(&[0; 31])]),
            raw(vec![
                id.clone(),
                at.clone(),
                bytes(&[0; 32]),
                bytes(&[0; 33]),
            ]),
            raw(vec![id.clone(), at.clone(), bytes(&[0; 32]), Value::Null]),
            raw(vec![
                id.clone(),
                at.clone(),
                bytes(&[0; 32]),
                bytes(&[0; 32]),
                bytes(&[0; 32]),
            ]),
            raw(vec![id.clone()]),
        ] {
            assert!(matches!(
                decode_manifest_for(4, &bad),
                Err(VaultError::Malformed(_))
            ));
        }
        assert_eq!(
            decode_manifest(&three_v3),
            decode_manifest_for(3, &three_v3)
        );
    }

    #[test]
    fn aad_layouts() {
        let vid = Uuid::from_u128(0x11);
        let sid = Uuid::from_u128(0x22);
        let aad = slot_aad(FORMAT_VERSION, vid, sid, &SlotKind::Password);
        assert_eq!(aad.len(), 4 + 2 + 16 + 16 + 8);
        assert_eq!(&aad[..4], b"RVLT");
        assert_eq!(FORMAT_VERSION, 5);
        assert_eq!(&aad[4..6], &[0, 5]);
        assert_eq!(&slot_aad(4, vid, sid, &SlotKind::Password)[4..6], &[0, 4]);
        assert_eq!(&slot_aad(1, vid, sid, &SlotKind::Password)[4..6], &[0, 1]);
        assert_eq!(&aad[6..22], vid.as_bytes());
        assert_eq!(&aad[22..38], sid.as_bytes());
        assert_eq!(&aad[38..], b"password");

        let aad = item_aad(FORMAT_VERSION, vid, sid, 0x0102);
        assert_eq!(aad.len(), 16 + 16 + 8 + 2);
        assert_eq!(&aad[32..40], &[0, 0, 0, 0, 0, 0, 1, 2]);
        assert_eq!(&aad[40..], &[0, 5]);
        assert_eq!(&item_aad(4, vid, sid, 0x0102)[40..], &[0, 4]);
        assert_eq!(&item_aad(1, vid, sid, 0x0102)[40..], &[0, 1]);

        // Versions 1 and 2: vault_id || item_count_be32 || version_be16 (22 bytes), plus
        // header_digest(32) for stamped files only (54 bytes).
        let aad = manifest_aad(2, vid, 3, None, None);
        assert_eq!(aad.len(), 16 + 4 + 2);
        assert_eq!(&aad[16..20], &[0, 0, 0, 3]);
        assert_eq!(&aad[20..], &[0, 2]);
        assert_eq!(&manifest_aad(1, vid, 3, None, None)[20..], &[0, 1]);
        let digest = [0xAB; DIGEST_LEN];
        let with = manifest_aad(2, vid, 3, Some(&digest), None);
        assert_eq!(with.len(), 16 + 4 + 2 + 32);
        assert_eq!(&with[..22], &aad[..]);
        assert_eq!(&with[22..], &digest);
        // Versions 3, 4 and 5: vault_id || item_count_be32 || version_be16 ||
        // header_digest(32) || manifest_record_digest(32), always 86 bytes.
        let record = [0xCD; DIGEST_LEN];
        for version in [3, 4, FORMAT_VERSION] {
            let aad = manifest_aad(version, vid, 3, Some(&digest), Some(&record));
            assert_eq!(aad.len(), 16 + 4 + 2 + 32 + 32);
            assert_eq!(&aad[..16], vid.as_bytes());
            assert_eq!(&aad[16..20], &[0, 0, 0, 3]);
            assert_eq!(&aad[20..22], &version.to_be_bytes());
            assert_eq!(&aad[22..54], &digest);
            assert_eq!(&aad[54..], &record);
        }

        // vault_id || ref.id || index_be32 || chunk_count_be32 || attachment_version_be16
        assert_eq!(ATTACHMENT_VERSION, 1);
        let aad = attachment_chunk_aad(ATTACHMENT_VERSION, vid, sid, 0x0102_0304, 0x0506_0708);
        assert_eq!(aad.len(), 16 + 16 + 4 + 4 + 2);
        assert_eq!(&aad[..16], vid.as_bytes());
        assert_eq!(&aad[16..32], sid.as_bytes());
        assert_eq!(&aad[32..36], &[1, 2, 3, 4]);
        assert_eq!(&aad[36..40], &[5, 6, 7, 8]);
        assert_eq!(&aad[40..], &[0, 1]);
        let mut expected = Vec::new();
        expected.extend_from_slice(vid.as_bytes());
        expected.extend_from_slice(sid.as_bytes());
        expected.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 0, 1]);
        assert_eq!(aad, expected);
        assert_ne!(
            aad,
            attachment_chunk_aad(ATTACHMENT_VERSION, vid, sid, 0x0506_0708, 0x0102_0304),
            "index and count are not interchangeable"
        );
        assert_eq!(
            &attachment_chunk_aad(2, vid, sid, 0, 1)[40..],
            &[0, 2],
            "a different attachment version changes the AAD"
        );
    }
}
