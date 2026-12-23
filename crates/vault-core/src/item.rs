//! Item model (`02-core-api.md` "Core types", `01-vault-format.md` §4 `ItemPlain`).
//!
//! `Item`, `Field` and `HistoryEntry` hold secrets, so none of them derive `Debug`; the manual
//! impls redact field values and history. A [`Rev`] is treated the same way: it can be a hash
//! of a secret value, so no formatting of any type here ever shows its bytes.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};

use ciborium::Value;
use rand::{RngCore, rngs::OsRng};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

/// Unix milliseconds. Always passed in by the caller; the core never reads a clock.
pub type Millis = u64;

/// Unknown CBOR map keys read from a file, preserved verbatim on re-serialisation (01 §9).
pub type Extras = Vec<(Value, Value)>;

/// `Field.kind`.
///
/// Forward compatibility (01 §9): a kind string this build does not know parses as
/// [`FieldKind::Other`], with the original string kept in [`Field::kind_raw`] and written back
/// unchanged. The former `"number"` kind (removed 2026-10-30) is handled the same way: it
/// reads as `Other` with `kind_raw = Some("number")` and is preserved on save. **Display rule:** the value of an `Other` field must be treated as sensitive
/// (masked by default, like a password) because this build cannot tell whether a newer kind
/// is secret; see [`FieldKind::is_sensitive`]. Everything else (merge, search, timestamps)
/// treats it as `text`. `Other` is never produced for a known string and is not part of
/// [`FieldKind::ALL`].
///
/// [`FieldKind::Section`] (on-disk `"section"`, added 2026-10-31 as a new enum string, no
/// version bump) is a visual heading, not a value: the field's `name` is the heading text and
/// its `value` is empty and ignored. The core does not enforce the empty value (it stores
/// whatever it is given); the app writes `""`. A section is never sensitive, is skipped by
/// the CSV export, is ignored by search, and `set_field` on one writes nothing to history.
/// It merges like any other field, by name and stamp. A build older than the variant reads
/// it as `Other` with `kind_raw = "section"` and preserves it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Text,
    Password,
    /// A masked secret expected to be short: license keys, CVVs, device PINs. Any characters
    /// are allowed (on-disk `"pin"`, added 2026-11-15 as a new enum string, no version bump).
    /// Sensitive like [`FieldKind::Password`]. App rule (not enforced here): no strength or
    /// reuse audit in the UI. A build older than the variant reads it as `Other` with
    /// `kind_raw = "pin"`, which is also masked.
    Pin,
    Totp,
    Url,
    Notes,
    Email,
    Date,
    MonthYear,
    /// A visual heading; `name` is the heading, `value` is empty and ignored. See the type
    /// docs.
    Section,
    /// A kind this build does not know; the on-disk string is in [`Field::kind_raw`]. Its
    /// value must be masked in any UI (`is_sensitive() == true`).
    Other,
}

impl FieldKind {
    /// Every *known* variant, in declaration order. [`FieldKind::Other`] is not listed.
    pub const ALL: [FieldKind; 10] = [
        FieldKind::Text,
        FieldKind::Password,
        FieldKind::Pin,
        FieldKind::Totp,
        FieldKind::Url,
        FieldKind::Notes,
        FieldKind::Email,
        FieldKind::Date,
        FieldKind::MonthYear,
        FieldKind::Section,
    ];

    /// The on-disk string of a known kind. For [`FieldKind::Other`] this is the placeholder
    /// `"other"`; use [`Field::kind_str`] to get the real on-disk string.
    pub fn as_str(self) -> &'static str {
        match self {
            FieldKind::Text => "text",
            FieldKind::Password => "password",
            FieldKind::Pin => "pin",
            FieldKind::Totp => "totp",
            FieldKind::Url => "url",
            FieldKind::Notes => "notes",
            FieldKind::Email => "email",
            FieldKind::Date => "date",
            FieldKind::MonthYear => "month_year",
            FieldKind::Section => "section",
            FieldKind::Other => "other",
        }
    }

    /// Inverse of [`FieldKind::as_str`] for *known* kinds; `None` for anything else (including
    /// `"other"`). Use this to validate user input; the parser maps `None` to
    /// [`FieldKind::Other`] and keeps the string in [`Field::kind_raw`].
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// True for [`FieldKind::Other`].
    pub fn is_other(self) -> bool {
        self == FieldKind::Other
    }

    /// Whether a UI must mask this field's value by default: `password`, `pin`, `totp`, and every
    /// unknown kind (a newer version may have added a secret kind; masking is the safe
    /// default). Card numbers are an item-level rule, not a field kind, and are not covered.
    /// A [`FieldKind::Section`] heading is never sensitive.
    pub fn is_sensitive(self) -> bool {
        matches!(
            self,
            FieldKind::Password | FieldKind::Pin | FieldKind::Totp | FieldKind::Other
        )
    }
}

/// The id of one VALUE a field has held (format 5 design §2, §3 `rev`): a new one whenever
/// the value changes, the same one through a rename or a change of kind, section or icon. A
/// history entry carries the `Rev` of the value it preserves, and that is its identity.
///
/// **Handle it like a secret.** An id made for data written before format version 5 is
/// derived from the value itself (UUIDv5), so a short PIN could be guessed from it. What the type guarantees is that it is never printed,
/// logged or exported by accident: there is no `Display`, `Debug` prints no byte, there is
/// no public accessor, and the bytes are wiped on drop. It is NOT a boundary against code
/// in the same process: `Hash` feeds the bytes to the caller's hasher, `Ord` allows a
/// bisection, and the public item encoder writes them. Never print, log, export or show
/// one. Equality, ordering (by the 16 bytes, the order the format's tie-breaks use) and
/// hashing are what callers get; none of them is constant-time, and none needs to be: a
/// `Rev` is an identifier inside the item's ciphertext, never an authenticator.
///
/// Where one is optional it is `None` only on a field or history entry a caller built
/// that no vault has taken yet: everything read from a file carries its id.
#[derive(Clone, PartialEq, Eq)]
pub struct Rev(Zeroizing<[u8; 16]>);

impl Rev {
    /// A fresh id for a new value: a random version 4 UUID from `OsRng`.
    pub fn random() -> Self {
        let mut raw = [0u8; 16];
        OsRng.fill_bytes(&mut raw);
        let id = uuid::Builder::from_random_bytes(raw).into_uuid();
        Self(Zeroizing::new(id.into_bytes()))
    }

    /// The id with exactly these bytes. The caller's array is a copy this type cannot wipe.
    pub fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The 16 bytes, for the codec and the id derivation only.
    pub(crate) fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// The id of a field's value that was written before format 5 gave values ids (design
    /// §6, the "field form"): UUIDv5(namespace = the field's id, name = `"v"` || value).
    /// The value goes in as the exact UTF-8 bytes stored, with no normalisation, so two
    /// devices that hold the same field with the same value derive the same id.
    pub(crate) fn for_value(field_id: Uuid, value: &str) -> Self {
        let mut name = Zeroizing::new(Vec::with_capacity(1 + value.len()));
        name.push(b'v');
        name.extend_from_slice(value.as_bytes());
        Self::derived(field_id, &name)
    }

    /// The id of a history entry written before format 5 (design §6, the "history form"):
    /// UUIDv5(namespace, name = `"h"` || `replaced_at` as u64 big-endian || value), where
    /// `namespace` is the entry's `field_id`, or the item's id when it has none.
    /// `replaced_at` must be the stamp as STORED, never a clamped one: a legacy deletion
    /// stamp finds its entry by deriving this id again.
    pub(crate) fn for_entry(namespace: Uuid, replaced_at: Millis, value: &str) -> Self {
        let mut name = Zeroizing::new(Vec::with_capacity(9 + value.len()));
        name.push(b'h');
        name.extend_from_slice(&replaced_at.to_be_bytes());
        name.extend_from_slice(value.as_bytes());
        Self::derived(namespace, &name)
    }

    /// UUIDv5 of `name` under `namespace`. The name holds a secret value and is wiped by
    /// the caller's buffer (sized up front, so it never moved). Stated limit: the `uuid`
    /// crate hashes inside `new_v5` and hands back a plain `Uuid`; its SHA-1 state and that
    /// return value cannot be wiped from here. The copy this function holds is.
    fn derived(namespace: Uuid, name: &[u8]) -> Self {
        let mut bytes = Uuid::new_v5(&namespace, name).into_bytes();
        let rev = Self(Zeroizing::new(bytes));
        bytes.zeroize();
        rev
    }

    /// Whether this id was derived from pre-5 data ([`Rev::for_value`], [`Rev::for_entry`])
    /// and not made by [`Rev::random`]: the UUID version bits say 5, not 4. That is all
    /// "derived" ever means; nothing is stored beside the id. Which of the two forms it is
    /// can only be told by deriving again from a value (and a stamp) and comparing.
    pub(crate) fn is_derived(&self) -> bool {
        self.0[6] >> 4 == 5
    }
}

impl Ord for Rev {
    fn cmp(&self, other: &Self) -> Ordering {
        self.as_bytes().cmp(other.as_bytes())
    }
}

impl PartialOrd for Rev {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Hash for Rev {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_bytes().hash(state);
    }
}

impl fmt::Debug for Rev {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rev([REDACTED])")
    }
}

/// One named value inside an item. The field is the merge unit (03-sync.md §5), identified
/// by [`Field::id`], never by name.
///
/// Since FI-1 (2026-10-31, format version 2) a field's identity is its random `id`: names
/// are labels that may repeat within an item and may be empty. A rename is an edit of the
/// same field, not a delete plus an add. Lookups by name ([`Item::field`],
/// [`crate::UnlockedVault::set_field_named`]) are conveniences that pick the first
/// non-section match ASCII case-insensitively and never match an empty name.
#[derive(Clone)]
pub struct Field {
    /// Stable identity, random v4 from [`Field::new`]. Written to the file always and
    /// required on read; a field first written by a version 1 build, without an id, carries
    /// the deterministic one of [`Field::derived_id`] since the file was upgraded.
    pub id: Uuid,
    /// Display label, e.g. `"username"`, `"password"`, `"totp"`. Not unique, may be empty.
    pub name: String,
    pub kind: FieldKind,
    /// The exact on-disk `kind` string when `kind == FieldKind::Other` (01 §9), else `None`.
    /// Written back verbatim by `serialize`; ignored for known kinds.
    pub kind_raw: Option<String>,
    /// For `Totp`, the full `otpauth://` URI.
    pub value: SecretString,
    pub modified_at: Millis,
    /// Optional grouping label.
    pub section: Option<String>,
    /// App-interpreted symbol name, e.g. `key`; none when `None`. Nothing secret.
    ///
    /// On disk (01 §4, 2026-11-07, no version bump) the `icon` key is written only when the
    /// name is non-empty; missing, `null` and `""` all read back as `None`, so `Some("")`
    /// is treated as "no icon" everywhere (it is never written and does not count as a
    /// change). Part of the field: it travels with the field in a merge (03 §5) and a change
    /// to it alone restamps the field.
    pub icon: Option<String>,
    /// The id of the current value (format 5 `rev`). `None` only on a field a caller built
    /// that no vault has taken yet. See [`Rev`] for how to handle it.
    pub rev: Option<Rev>,
    /// The values this one descends from or has beaten (format 5 `prior`): `(rev, stamp)`,
    /// newest first by `(stamp, rev)`, one pair per rev, at most
    /// [`crate::vault::LINEAGE_CAP`].
    pub prior: Vec<(Rev, Millis)>,
    /// Unknown keys preserved from the file (01 §9).
    pub extras: Extras,
}

impl Field {
    /// A field with a fresh random id.
    pub fn new(name: impl Into<String>, kind: FieldKind, value: SecretString, now: Millis) -> Self {
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            kind,
            kind_raw: None,
            value,
            modified_at: now,
            section: None,
            icon: None,
            rev: None,
            prior: Vec::new(),
            extras: Vec::new(),
        }
    }

    /// The icon as stored on disk: `Some` only for a non-empty name (01 §4 reads `""` as
    /// none and never writes it). The writer, the merge tie-break and change detection all
    /// go through this so `Some("")` and `None` are indistinguishable.
    pub fn icon_name(&self) -> Option<&str> {
        self.icon.as_deref().filter(|s| !s.is_empty())
    }

    /// The on-disk kind string the writer emits: the preserved `kind_raw` for an unknown kind
    /// (falling back to the `"other"` placeholder if a caller built an `Other` without one),
    /// else the known kind's string. `kind_raw` is deliberately ignored for known kinds so that
    /// changing a field's kind without clearing `kind_raw` cannot resurrect the old string.
    pub fn kind_str(&self) -> &str {
        if self.kind == FieldKind::Other {
            self.kind_raw.as_deref().unwrap_or("other")
        } else {
            self.kind.as_str()
        }
    }

    /// The id a field of a **format version 1** file gets when the file carries none (01 §9
    /// "version 2 and migration"). Deterministic so that two devices reading the same v1 file
    /// agree without talking: UUIDv5 with the owning item's id as the namespace over the
    /// bytes `"field:" || name || ":" || ordinal`, where `ordinal` is the number of earlier
    /// fields in that item with the same name (so the first `username` is ordinal 0, a
    /// second one 1, ...), written as unpadded decimal ASCII. The name goes in as its UTF-8
    /// bytes; an empty name yields `"field::0"`. The reader of versions 1 to 4 applied this
    /// to fields without an `id` key and the writer always emitted ids, so every such field
    /// carries this id explicitly in a format 5 file. This build's reader requires the key
    /// and derives nothing (2026-12-23); the function stays as the statement of where
    /// those ids come from, which the fixture tests hold the upgraded files against.
    pub fn derived_id(item_id: Uuid, name: &str, ordinal: usize) -> Uuid {
        let mut input = Vec::with_capacity(6 + name.len() + 1 + 20);
        input.extend_from_slice(b"field:");
        input.extend_from_slice(name.as_bytes());
        input.push(b':');
        input.extend_from_slice(ordinal.to_string().as_bytes());
        Uuid::new_v5(&item_id, &input)
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("kind_raw", &self.kind_raw)
            .field("value", &"[REDACTED]")
            .field("modified_at", &self.modified_at)
            .field("section", &self.section)
            .field("icon", &self.icon)
            .field("rev", &self.rev)
            .field(
                "prior",
                &format_args!("[{} revs redacted]", self.prior.len()),
            )
            .field(
                "extras",
                &format_args!("[{} extras redacted]", self.extras.len()),
            )
            .finish()
    }
}

/// A previous password value (01 §4). Capped at 10 per item by `set_field`.
#[derive(Clone)]
pub struct HistoryEntry {
    pub value: SecretString,
    pub replaced_at: Millis,
    /// The [`Field::id`] whose value this was (format version 2, optional key `field_id`).
    /// `None` for entries written before field ids existed and for entries a caller pushed
    /// without one; `set_field` on a `password` field records it. Not part of the history
    /// union key (`(value, replaced_at)`), so a v1 entry and its id-carrying twin dedupe to
    /// the one with the id.
    pub field_id: Option<Uuid>,
    /// The id of the value this entry preserves, and the entry's identity (format 5 `rev`).
    /// `None` only on an entry a caller built that no vault has taken yet. See [`Rev`].
    pub rev: Option<Rev>,
}

impl HistoryEntry {
    /// An entry without a [`HistoryEntry::rev`]: the vault gives it one when it takes the
    /// item (`insert`, `update`). Prefer this to a struct literal, which stops compiling
    /// whenever the entry gains a member.
    pub fn new(value: SecretString, replaced_at: Millis, field_id: Option<Uuid>) -> Self {
        Self {
            value,
            replaced_at,
            field_id,
            rev: None,
        }
    }
}

impl fmt::Debug for HistoryEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryEntry")
            .field("value", &"[REDACTED]")
            .field("replaced_at", &self.replaced_at)
            .field("field_id", &self.field_id)
            .field("rev", &self.rev)
            .finish()
    }
}

/// Removal marker for a history entry, by the entry's id (format 5 `removed_history_ids`).
/// Replaces the stamps of [`Item::removed_history`], the markers of the formats before 5,
/// so that a deletion names one entry exactly. Never
/// holds the value, but the [`Rev`] can be derived from it, so `Debug` shows no byte of it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HistoryTombstone {
    /// The removed entry's id.
    pub rev: Rev,
    /// The item stamp of the removal (unix millis).
    pub removed_at: Millis,
}

/// Removal marker for a field (01 §4 `removed_fields`, format version 2). Written by
/// [`crate::UnlockedVault::remove_field`] and by [`crate::UnlockedVault::update`] for every
/// field id that disappeared, so that a merge with a peer that still carries the field
/// drops it instead of resurrecting it (this closes the "field deletion resurrection" limit
/// of 03 §5). A field edited *after* the removal (strictly greater `modified_at`) survives
/// the merge and the marker is dropped. Holds no secret. Kept newest first and purged with
/// the item tombstones. The cap [`crate::vault::FIELD_TOMBSTONE_CAP`] is applied only by a
/// merge, and only over markers whose field is absent on both sides; a local removal never
/// truncates the list, so it may sit over the cap until a merge has seen both sides.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FieldTombstone {
    /// The removed field's id.
    pub id: Uuid,
    /// The item stamp of the removal (unix millis). A field whose `modified_at` is at or
    /// before this is considered removed.
    pub removed_at: Millis,
}

/// A reference to one encrypted attachment blob (01 §4 "Attachments (v1.1)"). Lives inside
/// the item's ciphertext, so the name, size and key are encrypted and the reference is
/// authenticated together with the item. The blob itself is immutable and stored next to the
/// vault as `<name>.vault.attachments/<id hex>.bin` (see [`crate::attachment`]).
///
/// Build one with [`crate::attachment::new_ref`]; `key` and `chunk_nonces` are then random
/// and consistent with `size`. No `Debug` derive: the manual impl redacts `key`.
#[derive(Clone)]
pub struct AttachmentRef {
    /// Random v4 id; also the blob file name (`attachment::blob_file_name`).
    pub id: Uuid,
    /// Original file name, for display only (not used to locate the blob).
    pub name: String,
    /// Plaintext length in bytes, at most [`crate::attachment::MAX_ATTACHMENT_SIZE`].
    pub size: u64,
    /// Per-attachment random 32-byte XChaCha20-Poly1305 key, wiped on drop.
    pub key: Zeroizing<[u8; 32]>,
    /// One random 24-byte nonce per chunk; `len()` is the chunk count
    /// (`max(1, ceil(size / CHUNK_SIZE))`).
    pub chunk_nonces: Vec<[u8; 24]>,
    /// When the reference was added (unix millis). Merge order key.
    pub added_at: Millis,
    /// Unknown keys preserved from the file (01 §9).
    pub extras: Extras,
}

impl AttachmentRef {
    /// Number of chunks in the blob (`chunk_nonces.len()`).
    pub fn chunk_count(&self) -> usize {
        self.chunk_nonces.len()
    }
}

impl fmt::Debug for AttachmentRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AttachmentRef")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("size", &self.size)
            .field("key", &"[REDACTED]")
            .field(
                "chunk_nonces",
                &format_args!("[{} nonces]", self.chunk_nonces.len()),
            )
            .field("added_at", &self.added_at)
            .field(
                "extras",
                &format_args!("[{} extras redacted]", self.extras.len()),
            )
            .finish()
    }
}

/// Removal marker for an attachment reference (01 §4, v1.1 `removed_attachments`). Written
/// by [`crate::UnlockedVault::remove_attachment_ref`] so that a merge with a peer that still
/// carries the reference drops it instead of resurrecting it (the blob may already be
/// pruned). Holds no secret. Purged with the item tombstones; the per-item cap
/// [`crate::vault::ATTACHMENT_TOMBSTONE_CAP`] is applied only by a merge, to markers whose
/// reference neither side still holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AttachmentTombstone {
    /// The removed reference's id.
    pub id: Uuid,
    /// The item stamp of the removal (unix millis). A reference whose `added_at` is at or
    /// before this is considered removed.
    pub removed_at: Millis,
}

/// An optional per-item icon choice (01 §4 `ItemPlain.icon`, v1.2, no version bump). Stored
/// by the core and interpreted by the app: `kind` names how to read `value` (the app uses
/// kinds such as `symbol`, `logo`, `image`), `color` is an optional app-defined colour, and
/// the core validates nothing beyond CBOR types. Nothing here is secret, so `Debug` is
/// derived. No `Eq`: `extras` holds `ciborium::Value`, which is only `PartialEq`.
///
/// Merge treats the icon as item metadata like `favorite` and `tags`: it travels with the
/// metadata winner and a differing icon makes two items unequal. There is no setter on
/// `UnlockedVault`; change it through [`crate::UnlockedVault::update`], which restamps the
/// item unconditionally.
#[derive(Clone, PartialEq, Debug)]
pub struct ItemIcon {
    /// How the app should interpret `value` (e.g. `symbol`, `logo`, `image`). Opaque to core.
    pub kind: String,
    /// The icon reference in the form `kind` implies (symbol name, domain, image id, ...).
    pub value: String,
    /// Optional app-defined colour. Omitted from the file when `None`.
    pub color: Option<String>,
    /// Unknown keys preserved from the icon map (01 §9), so a newer app's additions survive
    /// a read-write cycle by this build.
    pub extras: Extras,
}

impl ItemIcon {
    /// An icon with no colour and no extras.
    pub fn new(kind: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            value: value.into(),
            color: None,
            extras: Vec::new(),
        }
    }
}

/// A decrypted item. `id` and `modified_at` are stored in plaintext on the record; everything
/// else is inside the ciphertext.
///
/// There is no item category: `ItemPlain.kind` was removed on 2026-10-30 (templates add a
/// tag such as `login` / `note` / `card` / `identity` instead). A `kind` key read from an
/// older file is an ordinary unknown key: it lands in [`Item::extras`] and is re-emitted
/// verbatim, so old files round-trip byte-identically. The writer never emits one itself.
#[derive(Clone)]
pub struct Item {
    pub id: Uuid,
    pub title: String,
    /// Tombstone when `Some`.
    pub deleted_at: Option<Millis>,
    /// Device that made the latest change. After a merge restamp
    /// (`UnlockedVault::merge_from`, 2026-11-26) it is the metadata *winner's* device id,
    /// not necessarily the device that wrote the merged record: the merging device may save
    /// an item stamped `max + 1` under the peer's id.
    pub device_id: Uuid,
    pub favorite: bool,
    pub tags: Vec<String>,
    /// Optional icon choice (v1.2). `None` for every file written before it existed; the
    /// writer emits the key only when `Some`. Interpreted by the app, see [`ItemIcon`].
    pub icon: Option<ItemIcon>,
    /// When the item was created (unix millis; v1.3, optional, no version bump).
    /// [`Item::new`] sets `Some(now)`; every file written before the key existed reads as
    /// `None`, and the writer emits the key only when `Some`. Immutable metadata: a merge
    /// keeps the minimum of the two sides (or whichever is `Some`). A differing `created_at`
    /// alone is not a change of content (`merge::item_eq` ignores it), but a merge that
    /// adopts the peer's earlier value changes the persisted record, so that side restamps
    /// and reports `updated` like any other merge result (security review 2026-11-26 M-01).
    /// Importers set it from the source's creation time when it has one, else `now`.
    pub created_at: Option<Millis>,
    /// Per-attribute stamps (01 §4, 2026-10-31, optional keys, no bump): unix millis of the
    /// last change to `title`, `favorite`, `tags` (as one set) and `icon`, so that concurrent
    /// edits of *different* attributes on two devices both survive a merge (03 §5). Set by
    /// [`crate::UnlockedVault::update`] when the attribute changes (monotone, like field
    /// stamps) and filled by `insert` with the item stamp; `None` for items written before
    /// the keys existed, which the merge reads as the item's `modified_at`; the first
    /// mutation of such an item pins the unset stamps at the item stamp they implicitly had.
    /// `modified_at` is at least every one of them.
    pub title_modified_at: Option<Millis>,
    pub favorite_modified_at: Option<Millis>,
    pub tags_modified_at: Option<Millis>,
    pub icon_modified_at: Option<Millis>,
    pub fields: Vec<Field>,
    pub history: Vec<HistoryEntry>,
    /// Attachment references (01 §4, v1.1), kept in `(added_at, id)` ascending order, the
    /// merge's canonical order (03 §5), on every write path and on read. Empty for every v1
    /// file. Add and remove through [`crate::UnlockedVault::add_attachment_ref`] /
    /// `remove_attachment_ref` so the item is restamped; the blobs themselves are managed by
    /// `vault-sync`.
    pub attachments: Vec<AttachmentRef>,
    /// Removal markers for attachment references (v1.1), newest first. Written only when
    /// non-empty. Capped at [`crate::vault::ATTACHMENT_TOMBSTONE_CAP`] only by a merge (a
    /// local removal never drops a marker), so the list may be longer in between.
    pub removed_attachments: Vec<AttachmentTombstone>,
    /// The removal markers of the formats before 5: `replaced_at` stamps of history
    /// entries a user deleted then (01 §4 `removed_history`), newest first, deduplicated,
    /// capped at [`crate::vault::HISTORY_CAP`]. Never holds the value. Written only when
    /// non-empty. Nothing adds a stamp any more (a deletion writes
    /// [`Item::removed_history_ids`]); a stamp held here keeps removing the entries it
    /// removed then, wherever the item is brought to its normal form (`vault::lineage`).
    pub removed_history: Vec<Millis>,
    /// Removal markers for history entries by id (format 5 `removed_history_ids`), in the
    /// normal form of `vault::lineage`. Written by
    /// [`crate::UnlockedVault::remove_history_entry`], `remove_history_entry_by_rev` and
    /// `clear_history`, which restamp the item.
    pub removed_history_ids: Vec<HistoryTombstone>,
    /// Removal markers for fields (01 §4 `removed_fields`, format version 2), newest first,
    /// one per id. Written only when
    /// non-empty. Maintained by [`crate::UnlockedVault::update`] /
    /// [`crate::UnlockedVault::remove_field`]; a merge drops every field whose id has a
    /// marker with `removed_at >= field.modified_at`.
    pub removed_fields: Vec<FieldTombstone>,
    /// Must equal `max(field.modified_at, deleted_at, metadata change)`; the writer maintains it.
    pub modified_at: Millis,
    /// Unknown `ItemPlain` keys preserved from the file (01 §9).
    pub extras: Extras,
}

impl Item {
    /// A fresh item with a random id, no fields, `modified_at = now`, `created_at = Some(now)`.
    pub fn new(title: impl Into<String>, device_id: Uuid, now: Millis) -> Self {
        Self {
            id: Uuid::new_v4(),
            title: title.into(),
            deleted_at: None,
            device_id,
            favorite: false,
            tags: Vec::new(),
            icon: None,
            created_at: Some(now),
            title_modified_at: None,
            favorite_modified_at: None,
            tags_modified_at: None,
            icon_modified_at: None,
            fields: Vec::new(),
            history: Vec::new(),
            attachments: Vec::new(),
            removed_attachments: Vec::new(),
            removed_history: Vec::new(),
            removed_history_ids: Vec::new(),
            removed_fields: Vec::new(),
            modified_at: now,
            extras: Vec::new(),
        }
    }

    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }

    /// Whether the item is a card (05 §2.3): it carries the `card` tag (compared with
    /// [`tag_matches`]) or still holds the pre-template `kind: "card"` extra (key `kind`, a text
    /// value compared the same way). Removing the tag from a templated card makes it a
    /// non-card. The one copy of the rule: the app and the CLI both call it.
    pub fn is_card(&self) -> bool {
        self.tags.iter().any(|t| tag_matches(t, "card"))
            || self.extras.iter().any(|(k, v)| {
                k.as_text() == Some("kind") && v.as_text().is_some_and(|v| tag_matches(v, "card"))
            })
    }

    /// Whether `field` is this item's card number (05 §2.3, owner decision on security scan
    /// 2026-12-05 finding 29, refined 2026-12-06): the item [`is_card`](Item::is_card) and the
    /// field is named `number` (ASCII case-insensitive), is not [`FieldKind::is_sensitive`] and
    /// is not a [`FieldKind::Section`]. A password, PIN, TOTP or unknown-kind field named
    /// "Number" keeps its own kind's rule.
    pub fn is_card_number(&self, field: &Field) -> bool {
        !field.kind.is_sensitive()
            && field.kind != FieldKind::Section
            && field.name.eq_ignore_ascii_case("number")
            && self.is_card()
    }

    /// `true` when any of the eight lists a stripped tombstone empties (02 "Recently
    /// Deleted") is non-empty: `fields`, `history`, `attachments`, `removed_fields`,
    /// `removed_attachments`, `removed_history`, `removed_history_ids` (format 5; always
    /// empty below it) or `extras`. Content is what a strip removes;
    /// whether a tombstone is *in the trash* is [`Item::is_trashed`], which also covers a
    /// tombstone that never had content (a title-only item). Meaningful on live items too (an
    /// empty live item has no content), but only tombstones are ever stripped.
    pub fn has_content(&self) -> bool {
        !(self.fields.is_empty()
            && self.history.is_empty()
            && self.attachments.is_empty()
            && self.removed_fields.is_empty()
            && self.removed_attachments.is_empty()
            && self.removed_history.is_empty()
            && self.removed_history_ids.is_empty()
            && self.extras.is_empty())
    }

    /// `true` when this is a tombstone in Recently Deleted (02 "Recently Deleted",
    /// 2026-11-06 L1): `deleted_at` is set and either the tombstone still
    /// [has content](Item::has_content) or it has not been restamped since the delete
    /// (`modified_at <= deleted_at`). The second half is what puts a tombstone with nothing
    /// but a title and tags in the trash, and it is read off the stamps, not a new key:
    ///
    /// - `UnlockedVault::delete` leaves `deleted_at == modified_at` by construction (it
    ///   restamps and then copies the resulting `modified_at` into `deleted_at`).
    /// - A strip (`delete_permanently`, `expire_deleted`) restamps with
    ///   `stamp(now, previous) > previous >= deleted_at` and never moves `deleted_at`, so a
    ///   stripped tombstone always has `modified_at > deleted_at`. A strip is the only local
    ///   mutation that advances a content-less tombstone without re-deleting it.
    /// - A merge takes a tombstone whole, so the relation between its two stamps travels
    ///   with it. The one exception is the merge restamp (03 §5 "+1 bump", symmetric since
    ///   2026-11-26): whenever a merge replaces our item with a peer's tombstone whose
    ///   `modified_at` equals ours (two devices deleting at the same stamp, or a delete
    ///   against an edit at the same stamp), or with a merged tombstone that is neither
    ///   input record (e.g. the peer's tombstone carrying our earlier `created_at`), the
    ///   merged copy is stamped one past `deleted_at` and a title-only tombstone then reads
    ///   as stripped on that device (its title and tags are still on the shell, nothing
    ///   else was ever there). A tombstone with content is unaffected: the first half of the
    ///   rule keeps it in the trash however its stamps moved (that bump, or an attachment
    ///   added to a tombstone).
    ///
    /// A tombstone written before 2026-11-03 (fields emptied at delete time, both stamps
    /// equal) therefore counts as trashed until the first `expire_deleted` sweep restamps it.
    /// At `u64::MAX` the restamp saturates and cannot move past `deleted_at`, so a shell
    /// stripped there still reads as trashed (recovering it yields a live title-only item;
    /// nothing else is on it). Live items are never trashed.
    pub fn is_trashed(&self) -> bool {
        match self.deleted_at {
            Some(deleted_at) => self.has_content() || self.modified_at <= deleted_at,
            None => false,
        }
    }

    /// The effective stamp of each attribute for the merge (03 §5): the stored stamp, or
    /// the item's `modified_at` when the item carries none.
    pub fn title_stamp(&self) -> Millis {
        self.title_modified_at.unwrap_or(self.modified_at)
    }
    pub fn favorite_stamp(&self) -> Millis {
        self.favorite_modified_at.unwrap_or(self.modified_at)
    }
    pub fn tags_stamp(&self) -> Millis {
        self.tags_modified_at.unwrap_or(self.modified_at)
    }
    pub fn icon_stamp(&self) -> Millis {
        self.icon_modified_at.unwrap_or(self.modified_at)
    }

    /// The first non-section field whose name equals `name` ASCII case-insensitively, if
    /// any. A convenience for templates and importers that address fields by label (02
    /// "search", 2026-10-31 rule); the field's identity is [`Field::id`], see
    /// [`Item::field_by_id`]. Section headings ([`FieldKind::Section`]) never match, and an
    /// empty `name` never matches anything (a field may have an empty name since FI-1, but
    /// nothing looks one up that way).
    pub fn field(&self, name: &str) -> Option<&Field> {
        if name.is_empty() {
            return None;
        }
        self.fields
            .iter()
            .find(|f| f.kind != FieldKind::Section && f.name.eq_ignore_ascii_case(name))
    }

    /// The field with this id, if any.
    pub fn field_by_id(&self, id: Uuid) -> Option<&Field> {
        self.fields.iter().find(|f| f.id == id)
    }

    /// Whether `entry` is the value its field holds NOW and not a past one: it names a live
    /// field of this item (`field_id`) and carries both that field's value id
    /// ([`Field::rev`]) and its value. A merge at format 5 can leave such an entry (design
    /// §4 "Deletion", §9.2). A list of past values leaves it out, and it cannot be deleted
    /// ([`crate::UnlockedVault::remove_history_entry_by_rev`] refuses exactly the entries
    /// this is true for, and the stamp-keyed deletions skip them): a marker on it would
    /// name the value in use.
    ///
    /// Both must match, so an entry that only borrows the id (planted or damaged) is an
    /// old value like any other. An entry that merely holds the same VALUE under another
    /// id is a record of an earlier use of it and is not current either. Always `false`
    /// for an entry without an id.
    ///
    /// This is the one question about a [`Rev`] a caller has to ask; rows of a history
    /// list are told apart by [`HistoryEntry::rev`] itself (`Eq`, `Hash`), never shown.
    pub fn is_current_value(&self, entry: &HistoryEntry) -> bool {
        let field = entry.field_id.and_then(|id| self.field_by_id(id));
        field.is_some_and(|f| {
            entry.rev.is_some()
                && f.rev == entry.rev
                && f.value.expose_secret() == entry.value.expose_secret()
        })
    }

    /// The attachment reference with this id, if any.
    pub fn attachment(&self, id: Uuid) -> Option<&AttachmentRef> {
        self.attachments.iter().find(|a| a.id == id)
    }
}

impl fmt::Debug for Item {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Item")
            .field("id", &self.id)
            .field("title", &self.title)
            .field("deleted_at", &self.deleted_at)
            .field("device_id", &self.device_id)
            .field("favorite", &self.favorite)
            .field("tags", &self.tags)
            .field("icon", &self.icon)
            .field("created_at", &self.created_at)
            .field("title_modified_at", &self.title_modified_at)
            .field("favorite_modified_at", &self.favorite_modified_at)
            .field("tags_modified_at", &self.tags_modified_at)
            .field("icon_modified_at", &self.icon_modified_at)
            .field(
                "fields",
                &format_args!("[{} fields redacted]", self.fields.len()),
            )
            .field(
                "history",
                &format_args!("[{} entries redacted]", self.history.len()),
            )
            .field("attachments", &self.attachments)
            .field("removed_attachments", &self.removed_attachments)
            .field("removed_history", &self.removed_history)
            .field("removed_history_ids", &self.removed_history_ids)
            .field("removed_fields", &self.removed_fields)
            .field("modified_at", &self.modified_at)
            .field(
                "extras",
                &format_args!("[{} extras redacted]", self.extras.len()),
            )
            .finish()
    }
}

/// Most times longer (in UTF-8 bytes) the lowercase form of a string can be than the string.
/// Lowercasing is per character (plus the final-sigma context rule, which only picks between
/// two 2-byte letters): ASCII stays 1 byte, the longest growth is 2 -> 3 bytes ("İ" becomes
/// "i" + U+0307, "Ⱥ" becomes "ⱥ"), i.e. 1.5x, and no character grows 3x. 3 is therefore a
/// safe over-estimate.
const LOWERCASE_GROWTH: usize = 3;
/// Lowercasing never shrinks below a third either (the Kelvin sign, 3 bytes, becomes "k", 1).
const LOWERCASE_SHRINK: usize = 3;

/// Whether two trimmed tags of these byte lengths could be equal after lowercasing: equal
/// lowercase forms mean `a_len <= GROWTH * lower_len` and `lower_len <= SHRINK * b_len`, and
/// the same from the other side, so the lengths differ by at most a factor of
/// `GROWTH * SHRINK` (9). A pure comparison of two numbers: it is the gate that keeps a huge
/// tag from costing work when the other one is short.
fn lengths_can_match(a_len: usize, b_len: usize) -> bool {
    let k = LOWERCASE_GROWTH.saturating_mul(LOWERCASE_SHRINK);
    a_len <= b_len.saturating_mul(k) && b_len <= a_len.saturating_mul(k)
}

/// Longest tag the apps accept, in bytes of UTF-8 as stored (padding included). The one limit for
/// tags typed in the app, given on the CLI and imported ([`crate::import::MAX_IMPORTED_TAG_LEN`]).
/// Core does NOT enforce it in `update` or `insert`: a peer or an older file may carry a longer
/// tag, and a cap there would refuse merges. Callers that take a tag from a person check
/// [`tag_fits`] first.
pub const MAX_TAG_LEN: usize = 256;

/// Whether `tag` is within [`MAX_TAG_LEN`] bytes.
pub fn tag_fits(tag: &str) -> bool {
    tag.len() <= MAX_TAG_LEN
}

/// The one rule for comparing tags: surrounding whitespace ignored, Unicode
/// case-insensitive. Used by [`Item::is_card`] and, in the app, by every tag lookup.
pub fn tag_matches(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    // Before any scan or lowercasing: lengths that cannot match end the call at once, so the
    // work below is bounded by a small multiple of the shorter trimmed tag. `trim` above still
    // scans any padding at either end, so a tag padded with whitespace that is already in a
    // vault or was made in the app costs a linear scan per call; imported tags are capped.
    if !lengths_can_match(a.len(), b.len()) {
        return false;
    }
    // `str::to_lowercase` maps character by character except for one context rule: a
    // word-final capital sigma becomes "ς", not "σ" (so "ΟΔΟΣ" matches "οδος"). Without
    // a "Σ" on either side the lazy comparison below gives exactly the same answer.
    if a.contains('\u{3a3}') || b.contains('\u{3a3}') {
        return a.to_lowercase() == b.to_lowercase();
    }
    // Lazily, without allocating: a mismatch stops at its first differing character.
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;

    /// Sixteen bytes no other member of the test values below can produce in any spelling.
    const REV_BYTES: [u8; 16] = [
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
        0xb0,
    ];

    /// Panics if `out` shows `REV_BYTES` as hex (either case, with or without the hyphens
    /// of a UUID) or as the decimal list a byte array prints as, plain or pretty.
    fn assert_no_rev_bytes(out: &str) {
        let lower = out.to_lowercase().replace('-', "");
        assert!(!lower.contains("a1a2"), "hex of a rev in: {out}");
        let digits: String = out.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(!digits.contains("161,162"), "bytes of a rev in: {out}");
        assert!(out.contains("REDACTED"), "nothing redacted in: {out}");
    }

    #[test]
    fn debug_of_field_entry_marker_and_item_shows_no_rev_bytes() {
        let rev = || Rev::from_bytes(REV_BYTES);
        let mut field = Field::new("pin", FieldKind::Pin, SecretString::new("1234".into()), 5);
        field.id = Uuid::nil();
        field.rev = Some(rev());
        field.prior = vec![(rev(), 3), (rev(), 2)];
        let mut entry = HistoryEntry::new(SecretString::new("0000".into()), 4, None);
        entry.rev = Some(rev());
        let marker = HistoryTombstone {
            rev: rev(),
            removed_at: 6,
        };
        let mut item = Item::new("Card", Uuid::nil(), 7);
        item.id = Uuid::nil();
        item.fields.push(field.clone());
        item.history.push(entry.clone());
        item.removed_history_ids.push(marker.clone());

        let shown = [
            format!("{:?}", rev()),
            format!("{field:?}"),
            format!("{entry:?}"),
            format!("{marker:?}"),
            format!("{item:?}"),
            format!("{:#?}", rev()),
            format!("{field:#?}"),
            format!("{entry:#?}"),
            format!("{marker:#?}"),
            format!("{item:#?}"),
        ];
        for out in &shown {
            assert_no_rev_bytes(out);
        }
        // The check itself has teeth: both spellings of the bytes are caught.
        let hex = Uuid::from_bytes(REV_BYTES).to_string();
        let list = format!("{REV_BYTES:?}");
        for leak in [hex, list] {
            let caught = std::panic::catch_unwind(|| assert_no_rev_bytes(&leak));
            assert!(caught.is_err(), "not caught: {leak}");
        }
        // What is not secret stays readable.
        assert!(format!("{marker:?}").contains("removed_at: 6"));
        assert!(format!("{field:?}").contains("[2 revs redacted]"));
    }

    #[test]
    fn rev_orders_and_compares_by_its_bytes() {
        let at = |i: usize, b: u8| {
            let mut bytes = [0x55u8; 16];
            bytes[i] = b;
            bytes
        };
        let samples = [
            [0u8; 16],
            [0xffu8; 16],
            at(0, 0x00),
            at(0, 0x80),
            at(0, 0xff),
            at(15, 0x00),
            at(15, 0xff),
            at(7, 0x54),
            at(7, 0x56),
            REV_BYTES,
        ];
        for a in samples {
            for b in samples {
                let (ra, rb) = (Rev::from_bytes(a), Rev::from_bytes(b));
                assert_eq!(ra.cmp(&rb), a.cmp(&b), "{a:?} against {b:?}");
                assert_eq!(ra.partial_cmp(&rb), Some(a.cmp(&b)));
                assert_eq!(ra == rb, a == b);
                assert_eq!(ra.as_bytes(), &a);
            }
        }
        // Equal ids hash alike, so a set holds each once.
        let set: std::collections::HashSet<Rev> = samples
            .iter()
            .chain(&samples)
            .map(|b| Rev::from_bytes(*b))
            .collect();
        assert_eq!(set.len(), samples.len());
    }

    #[test]
    fn a_random_rev_is_a_version_4_uuid_and_a_new_one_each_time() {
        let (a, b) = (Rev::random(), Rev::random());
        assert_ne!(a, b);
        for rev in [&a, &b] {
            let id = Uuid::from_bytes(*rev.as_bytes());
            assert_eq!(id.get_version_num(), 4);
            assert_eq!(id.get_variant(), uuid::Variant::RFC4122);
        }
    }

    /// Design §6, pinned. Computed outside this crate, twice (Python `hashlib` and OpenSSL
    /// `sha1` over namespace || name, version and variant bits set by hand).
    #[test]
    fn derived_ids_match_the_pinned_vectors() {
        let field = Uuid::from_u128(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);
        let item = Uuid::from_u128(0x0f0e_0d0c_0b0a_0908_0706_0504_0302_0100);
        let (value, at) = ("correct horse é🔑", 1_700_000_000_123);
        let vectors: [(Rev, u128); 6] = [
            (
                Rev::for_value(field, value),
                0x4ade_3634_7b38_540d_a111_1a3c_4f5e_8233,
            ),
            (
                Rev::for_value(field, ""),
                0xfe98_477a_53e5_5abe_a68a_32c0_3f20_d7e3,
            ),
            (
                Rev::for_entry(field, at, value),
                0x14cf_bf8d_90d8_516d_8aea_5469_d742_b86b,
            ),
            (
                Rev::for_entry(item, at, value),
                0x67da_c1b4_17c8_5158_bacc_504b_996e_f4cf,
            ),
            (
                Rev::for_entry(field, 0, ""),
                0x3c01_e728_f8ce_5297_959d_e319_4347_6971,
            ),
            (
                Rev::for_entry(field, u64::MAX, value),
                0x5c36_0611_3fb1_5c15_af8d_0211_8160_0ce8,
            ),
        ];
        for (i, (rev, want)) in vectors.into_iter().enumerate() {
            // No `assert_eq!`: a failure names the vector and never shows an id.
            assert!(rev == Rev::from_bytes(want.to_be_bytes()), "vector {i}");
            assert!(rev.is_derived(), "vector {i}");
        }
        assert!(!Rev::random().is_derived());
    }

    /// Design §6 again, from a committed script: `tests/fixtures/derived_ids.py` computes
    /// these with Python's `uuid.uuid5` from the design text alone (not from this code).
    /// Inputs and outputs are copied from it; a change on either side must be explained,
    /// never matched.
    #[test]
    fn derived_ids_match_the_python_script_vectors() {
        let field = Uuid::from_u128(0x5eed_0000_0000_4000_8000_0000_0000_f1e1);
        let item = Uuid::from_u128(0x5eed_0000_0000_4000_8000_0000_0000_17e3);
        let (value, at) = ("correct horse", 1_700_000_000_123);
        let multi = "p\u{e4}ssw\u{f6}rd \u{9375} \u{1f510}";
        assert_eq!(
            multi.as_bytes(),
            [
                0x70, 0xc3, 0xa4, 0x73, 0x73, 0x77, 0xc3, 0xb6, 0x72, 0x64, 0x20, 0xe9, 0x8d, 0xb5,
                0x20, 0xf0, 0x9f, 0x94, 0x90
            ]
        );
        // `replaced_at` 0 and one at or above 2^56 (review N4): all eight bytes, in order.
        let high = 0x0102_0304_0506_0708;
        let vectors: [(Rev, u128); 9] = [
            (
                Rev::for_value(field, value),
                0x5dab_d6d0_e3c0_53f6_b0be_eee1_1d3e_f7bd,
            ),
            (
                Rev::for_entry(field, at, value),
                0x86db_425d_5156_5603_b307_60d8_2f1b_f45e,
            ),
            (
                Rev::for_entry(item, at, value),
                0x6ce6_1e40_353f_5b8b_9349_ebce_fead_fe55,
            ),
            (
                Rev::for_value(field, ""),
                0xe75c_5a97_7298_5121_84f9_a1cd_bafe_6f12,
            ),
            (
                Rev::for_entry(field, at, ""),
                0x3997_703a_1fc5_5af7_8d26_16b1_df2a_6f98,
            ),
            (
                Rev::for_value(field, multi),
                0x3798_4e63_46ee_5f28_9357_dc14_f0bf_c9a9,
            ),
            (
                Rev::for_entry(field, at, multi),
                0x9199_5fe4_ce3d_51ee_971c_d0dd_25b9_4e85,
            ),
            (
                Rev::for_entry(field, 0, value),
                0x916c_0a26_8b86_5ff3_9223_dc93_ca56_eb91,
            ),
            (
                Rev::for_entry(field, high, value),
                0x6a88_02af_ffe2_52b9_8da0_379f_e867_d143,
            ),
        ];
        for (i, (rev, want)) in vectors.into_iter().enumerate() {
            // No `assert_eq!`: a failure names the vector and never shows an id.
            assert!(rev == Rev::from_bytes(want.to_be_bytes()), "vector {i}");
        }
    }

    #[test]
    fn a_built_field_entry_and_item_carry_no_format_5_ids() {
        let field = Field::new("a", FieldKind::Text, SecretString::new("v".into()), 1);
        assert!(field.rev.is_none() && field.prior.is_empty());
        let entry = HistoryEntry::new(SecretString::new("v".into()), 1, Some(field.id));
        assert!(entry.rev.is_none());
        assert_eq!((entry.replaced_at, entry.field_id), (1, Some(field.id)));
        assert!(
            Item::new("t", Uuid::nil(), 1)
                .removed_history_ids
                .is_empty()
        );
    }

    #[test]
    fn tag_fits_counts_stored_bytes() {
        assert!(tag_fits("") && tag_fits(&"a".repeat(MAX_TAG_LEN)));
        assert!(!tag_fits(&"a".repeat(MAX_TAG_LEN + 1)));
        // Bytes, not characters: 129 two-byte characters are 258 bytes.
        assert!(tag_fits(&"é".repeat(128)) && !tag_fits(&"é".repeat(129)));
        assert!(!tag_fits(&format!("{}  ", "a".repeat(MAX_TAG_LEN))));
        assert_eq!(crate::import::MAX_IMPORTED_TAG_LEN, MAX_TAG_LEN);
    }

    #[test]
    fn length_gate_is_a_pure_number_check() {
        let mib8 = 8 * 1024 * 1024;
        assert!(!lengths_can_match(mib8, 4) && !lengths_can_match(4, mib8));
        assert!(!lengths_can_match(1, 0) && lengths_can_match(0, 0));
        assert!(lengths_can_match(mib8, mib8) && lengths_can_match(3, 1));
        assert!(!lengths_can_match(usize::MAX, 1));
        // Every character's lowercase form stays within the stated growth and shrink.
        for c in (0..=0x10_ffff).filter_map(char::from_u32) {
            let up = c.len_utf8();
            let low: usize = c.to_lowercase().map(char::len_utf8).sum();
            assert!(
                low <= up * LOWERCASE_GROWTH && up <= low * LOWERCASE_SHRINK,
                "{c:?}"
            );
        }
    }

    #[test]
    fn kind_strings_match_serde_names() {
        for k in FieldKind::ALL {
            let v = Value::serialized(&k).unwrap();
            assert_eq!(v, Value::Text(k.as_str().to_owned()));
            assert_eq!(FieldKind::parse(k.as_str()), Some(k));
        }
        assert_eq!(FieldKind::parse("nope"), None);
        assert_eq!(
            FieldKind::parse("other"),
            None,
            "placeholder is not a known kind"
        );
        assert_eq!(
            FieldKind::parse("number"),
            None,
            "removed 2026-10-30; reads as Other"
        );
        assert!(!FieldKind::ALL.iter().any(|k| k.as_str() == "number"));
        assert!(FieldKind::Other.is_sensitive() && FieldKind::Password.is_sensitive());
        assert!(!FieldKind::Text.is_sensitive());
        assert_eq!(FieldKind::parse("section"), Some(FieldKind::Section));
        assert_eq!(FieldKind::Section.as_str(), "section");
        assert!(
            !FieldKind::Section.is_sensitive(),
            "a heading is never masked"
        );
    }

    #[test]
    fn pin_kind_round_trips_through_parse_and_as_str() {
        assert_eq!(FieldKind::parse("pin"), Some(FieldKind::Pin));
        assert_eq!(FieldKind::Pin.as_str(), "pin");
        assert_eq!(
            Value::serialized(&FieldKind::Pin).unwrap(),
            Value::Text("pin".to_owned())
        );
        assert!(!FieldKind::Pin.is_other());
    }

    #[test]
    fn pin_kind_is_sensitive() {
        assert!(FieldKind::Pin.is_sensitive());
    }

    #[test]
    fn all_lists_pin_right_after_password() {
        let pw = FieldKind::ALL
            .iter()
            .position(|k| *k == FieldKind::Password)
            .unwrap();
        assert_eq!(FieldKind::ALL.get(pw + 1), Some(&FieldKind::Pin));
        assert_eq!(
            FieldKind::ALL
                .iter()
                .filter(|k| **k == FieldKind::Pin)
                .count(),
            1
        );
    }

    #[test]
    fn derived_field_id_is_uuid_v5_over_the_documented_bytes() {
        let item = Uuid::from_u128(0x1234);
        let id = Field::derived_id(item, "username", 0);
        assert_eq!(id, Uuid::new_v5(&item, b"field:username:0"));
        assert_eq!(id.get_version_num(), 5);
        assert_eq!(
            Field::derived_id(item, "", 7),
            Uuid::new_v5(&item, b"field::7"),
            "empty name, unpadded decimal ordinal"
        );
        assert_ne!(
            Field::derived_id(item, "username", 1),
            id,
            "ordinal matters"
        );
        assert_ne!(
            Field::derived_id(Uuid::from_u128(0x5678), "username", 0),
            id,
            "item id is the namespace"
        );
        assert_ne!(
            Field::derived_id(item, "Username", 0),
            id,
            "name is byte-exact"
        );
    }

    #[test]
    fn field_lookup_by_name_skips_sections_and_empty_names() {
        let mut item = Item::new("t", Uuid::nil(), 1);
        let s = SecretString::new("v".into());
        item.fields
            .push(Field::new("Password", FieldKind::Section, s.clone(), 1));
        item.fields
            .push(Field::new("", FieldKind::Text, s.clone(), 1));
        item.fields
            .push(Field::new("password", FieldKind::Password, s.clone(), 1));
        item.fields
            .push(Field::new("PASSWORD", FieldKind::Text, s, 1));
        assert_eq!(item.field("Password").unwrap().id, item.fields[2].id);
        assert!(item.field("").is_none(), "empty name never matches");
        assert_eq!(item.field_by_id(item.fields[1].id).unwrap().name, "");
        assert!(item.field_by_id(Uuid::nil()).is_none());
        assert!(
            Field::new("x", FieldKind::Text, SecretString::new("".into()), 1).id
                != Field::new("x", FieldKind::Text, SecretString::new("".into()), 1).id
        );
    }

    #[test]
    fn new_item_is_stamped_created_at_now() {
        let item = Item::new("t", Uuid::nil(), 1_234);
        assert_eq!(item.created_at, Some(1_234));
        assert_eq!(item.modified_at, 1_234);
    }

    #[test]
    fn kind_str_prefers_raw_only_for_other() {
        let mut f = Field::new("f", FieldKind::Other, SecretString::new("v".into()), 1);
        assert_eq!(f.kind_str(), "other", "fallback placeholder");
        f.kind_raw = Some("future-field-kind".into());
        assert_eq!(f.kind_str(), "future-field-kind");
        f.kind = FieldKind::Text;
        assert_eq!(f.kind_str(), "text", "raw ignored for known kinds");
    }

    #[test]
    fn debug_redacts_secrets() {
        let mut item = Item::new("t", Uuid::nil(), 1);
        item.fields.push(Field::new(
            "password",
            FieldKind::Password,
            SecretString::new("hunter2".to_owned()),
            1,
        ));
        item.history.push(HistoryEntry {
            value: SecretString::new("hunter1".to_owned()),
            replaced_at: 0,
            field_id: Some(item.fields[0].id),
            rev: None,
        });
        item.extras.push((
            Value::Text("attachments".into()),
            Value::Text("secret-att".into()),
        ));
        item.fields[0]
            .extras
            .push((Value::Text("x".into()), Value::Text("secret-ext".into())));
        item.attachments.push(AttachmentRef {
            id: Uuid::nil(),
            name: "doc.pdf".into(),
            size: 3,
            key: Zeroizing::new([0xA7; 32]),
            chunk_nonces: vec![[0xB8; 24]],
            added_at: 2,
            extras: vec![(
                Value::Text("y".into()),
                Value::Text("secret-att-ext".into()),
            )],
        });
        item.icon = Some(ItemIcon {
            kind: "symbol".into(),
            value: "key.fill".into(),
            color: Some("#ff0000".into()),
            extras: vec![(Value::Text("z".into()), Value::Integer(1.into()))],
        });
        let s = format!(
            "{item:?} {:?} {:?} {:?}",
            item.fields[0], item.history[0], item.attachments[0]
        );
        assert!(
            s.contains("key.fill"),
            "icon is not secret: printed in full"
        );
        assert!(!s.contains("hunter"));
        assert!(!s.contains("secret-"));
        // Key and nonce bytes in any rendering: the decimal list Debug would print (commas and
        // spaces cannot occur in the random UUIDs also printed here) and long hex runs (16
        // digits of one byte repeated: a chance collision with a random id is negligible).
        let key_dec = format!("{:?}", [0xA7u8; 32]);
        let key_dec_run = "167, 167, 167";
        let nonce_dec = format!("{:?}", [0xB8u8; 24]);
        let nonce_dec_run = "184, 184, 184";
        for needle in [
            key_dec.as_str(),
            key_dec_run,
            "a7a7a7a7a7a7a7a7",
            "A7A7A7A7A7A7A7A7",
        ] {
            assert!(!s.contains(needle), "key bytes must not appear: {needle}");
        }
        for needle in [
            nonce_dec.as_str(),
            nonce_dec_run,
            "b8b8b8b8b8b8b8b8",
            "B8B8B8B8B8B8B8B8",
        ] {
            assert!(
                !s.contains(needle),
                "nonce bytes are not printed either: {needle}"
            );
        }
        assert!(s.contains("doc.pdf"));
        assert!(s.contains("REDACTED"));
        assert!(s.contains("1 extras redacted"));
    }
}
