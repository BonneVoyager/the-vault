//! Error types per `specs/01-vault-format.md` §7. The listing there carries every variant,
//! the later additions included: [`VaultError::NoUsableSlot`] (forward compatibility, 01
//! §9), the field-identity pair [`VaultError::FieldNotFound`] /
//! [`VaultError::AmbiguousField`] (02 `set_field`, `set_field_named`, `remove_field`),
//! [`VaultError::RestoreRefused`] (02 "restore", 2026-12-02),
//! [`VaultError::ResealRefused`] (02 "attachments", security review 2026-12-04 I-35) and
//! [`VaultError::StaleKeyEpoch`] (02 "merge", 2026-12-19), which only a merge with a
//! format 5 vault returns.

use uuid::Uuid;

/// Every failure `vault-core` can report while parsing, unlocking or verifying a vault.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    /// The first four bytes are not `b"RVLT"`.
    #[error("not a vault file (bad magic)")]
    BadMagic,
    /// `format_version` is outside what this build reads: above `FORMAT_VERSION` (a newer
    /// build wrote the file), below `MIN_FORMAT_VERSION` (a previous format, no longer
    /// read), or 0 (never existed: damage). The value is the file's unauthenticated label.
    #[error("unsupported vault format version {0}")]
    UnsupportedVersion(u16),
    /// The byte string ends before the fixed prefix or the declared header does.
    #[error("vault file is truncated")]
    Truncated,
    /// CBOR or structural damage (wrong types, missing keys, trailing bytes, ...).
    #[error("vault file is malformed: {0}")]
    Malformed(String),
    /// Every `password` slot failed to unwrap and the header parsed cleanly.
    #[error("wrong password")]
    WrongPassword,
    /// The header parsed cleanly but holds no slot this build can unlock with the credential
    /// offered: `unlock` found no `password` slot at all, or `unlock_with_kek` was pointed at
    /// a slot whose `kind` this build does not know (written by a newer version, 01 §9).
    /// Distinct from [`VaultError::WrongPassword`] so the app can say "this vault uses an
    /// unlock method this version does not support" instead of "wrong password".
    #[error("no key slot this version can unlock (vault written by a newer version?)")]
    NoUsableSlot,
    /// An AEAD tag or the manifest cross-check failed.
    #[error("vault file has been tampered with: {0:?}")]
    Tampered(TamperKind),
    /// A field operation named a field the item does not have: no field with that id
    /// (`set_field`, `remove_field`) or no non-section field with that name
    /// (`set_field_named`). Documented extension to the 01 §7 enum (field identity, FI-1).
    #[error("no such field on this item")]
    FieldNotFound,
    /// `set_field_named` found more than one non-section field with that name (field names
    /// are not unique since FI-1); address the field by id instead. Documented extension to
    /// the 01 §7 enum.
    #[error("more than one field has that name; address it by id")]
    AmbiguousField,
    /// `UnlockedVault::restore_content_from` refused the backup; nothing was changed.
    /// Documented extension to the 01 §7 enum (02 "restore", 03 §4; 2026-12-02), so a
    /// caller tells the reasons apart by type instead of by message text.
    #[error("restore refused: {0}")]
    RestoreRefused(RestoreRefusal),
    /// `UnlockedVault::replace_attachment_refs_and_rotate` refused its swap set: a key
    /// replacement must re-seal every attachment reference the vault holds, each exactly
    /// once (01 §3). Nothing was changed. Documented extension to the 01 §7 enum (security
    /// review 2026-12-04 I-35), so a caller tells a swap set that does not fit the vault
    /// apart from a damaged file by type instead of by message text.
    #[error("re-seal refused: {0}")]
    ResealRefused(ResealRefusal),
    /// `UnlockedVault::merge_from` refused the pair; nothing was changed. The two vaults
    /// are at different format versions and the one at the newer version does not hold a
    /// key rotation the other vault made: either it carries the lesser `key_epoch` (it was
    /// upgraded on a device that has not seen the rotation; owner decision 2026-12-18,
    /// typed 2026-12-19), or the epochs are equal and the two vault keys differ (each side
    /// rotated without the other; owner decision 2026-12-21). Merging in either direction
    /// would let the version alone decide which key stays. Not a damaged file: the vault
    /// at the OLDER format version is upgraded first, then the merge goes through (by the
    /// epoch in the first case, by the later header stamp in the second). No payload; the
    /// text holds nothing read from either file.
    #[error(
        "merge refused: the vault at the newer format version does not hold the key the other vault rotated to; upgrade the vault at the older format version first"
    )]
    StaleKeyEpoch,
}

/// Why `UnlockedVault::replace_attachment_refs_and_rotate` refused its swap set. Each
/// variant names the first offending `(item, attachment)` pair: of the swaps in call order
/// for [`ResealRefusal::Unknown`] and [`ResealRefusal::Duplicate`], of the vault's
/// references in `attachment_refs()` order for [`ResealRefusal::Missing`] and for a
/// `Duplicate` the vault itself holds. Item and
/// attachment ids are not secrets (an item id is plaintext in the file, an attachment id is
/// its blob's file name); nothing else of the vault is in the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ResealRefusal {
    /// The vault holds this reference (on a live item or on one in the trash) and no swap
    /// names it: after the rotation it would still point at a blob sealed under a key the
    /// old vault key gave away.
    #[error("no swap names attachment {attachment} on item {item}")]
    Missing { item: Uuid, attachment: Uuid },
    /// A swap names an item the vault does not hold, or an attachment that item does not
    /// reference.
    #[error("a swap names attachment {attachment} on item {item}, which the vault does not hold")]
    Unknown { item: Uuid, attachment: Uuid },
    /// Two swaps name the same reference; or the vault itself holds this attachment id
    /// twice on this item, whatever the swaps say (reported before anything else: such an
    /// item cannot be re-sealed until one copy is removed).
    #[error("two swaps name attachment {attachment} on item {item}")]
    Duplicate { item: Uuid, attachment: Uuid },
}

/// Why `UnlockedVault::restore_content_from` refused a backup. The texts name no item and
/// hold nothing read from a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum RestoreRefusal {
    /// The backup carries another `vault_id`: it is not a backup of this vault.
    #[error("the backup belongs to another vault")]
    OtherVault,
    /// The backup is sealed under another vault key and the caller passed
    /// `RestoreSource::SameKey`. A backup from before a key replacement is restored only
    /// with `RestoreSource::OtherKey`, on the caller's word and the user's request.
    #[error("the backup is sealed under another vault key")]
    OtherKey,
    /// An item the backup holds, live or in its trash, already carries the greatest
    /// possible stamp in the current vault or in the backup, so the restored content
    /// could not win a merge strictly.
    #[error("an item already carries the greatest possible stamp")]
    StampExhausted,
}

/// Which part of the file failed its integrity check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TamperKind {
    /// Reserved by the spec for structural header damage. Per 01 §7, slot tag failures are
    /// reported as [`VaultError::WrongPassword`], and structural damage as
    /// [`VaultError::Malformed`], so this variant is currently never produced by this crate.
    Header,
    /// The item record with this id failed its AEAD tag (modified, swapped between vaults,
    /// or its plaintext `modified_at` was edited), or (format version 3) its unknown
    /// plaintext keys differ from what the manifest recorded for it (injected, altered or
    /// removed; 01 §4).
    Item(Uuid),
    /// The manifest failed its tag or its `(id, modified_at)` pairs do not match the records.
    Manifest,
    /// Reserved by the spec. The item count is bound into the manifest AAD, so a count
    /// mismatch surfaces as [`TamperKind::Manifest`]; this variant is currently never produced.
    ItemCount,
}
