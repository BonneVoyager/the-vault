//! The authenticated Touch ID policy entry (specs/04-macos.md §2 "Authenticated policy
//! entry", owner decision 2026-12-04; security review 2026-12-04 M-03, I-28, L-56).
//!
//! After every master-password proof (unlock, create, Change Password, Re-calibrate, the
//! re-entered password after a key change elsewhere, enabling Touch ID) this vault's own
//! [`TouchIdPolicy`] is rewritten with the sorted ids of the header's `password` slots,
//! SHA-256 of its KDF salt and `mac = local_state_mac(msg)` ([`encode`]). Before an unlock
//! the entry stays a hint; an entry without a seal (an older build's) means "password
//! required" until the next password unlock seals it. Every Touch ID unlock goes through
//! `SyncedVault::unlock_with_kek_checked`, whose check is [`judge`]: on the vault just
//! opened, before vault-sync merges, writes, cleans up or announces anything, it verifies
//! the MAC and compares the ids and the salt hash with that header; refused, the session
//! stays locked with the requirement of 05 §2.2.
//!
//! Failed Touch ID attempts are counted without a key: `failed_touch_attempts` is a running
//! count beside the sealed fields, outside the MAC; the policy adds it to the sealed
//! baseline `sealed_failed_attempts` (0 at every seal). Counting never breaks the MAC, and
//! editing the running count down gains at most the reset 04 §2 states; the sealed
//! timestamp cannot be moved without failing the check.
//!
//! Version 2 (security scan 2026-12-05 finding 78, owner decision 2026-12-07) also seals the
//! enclave slot id this Mac enrolled, or null while that id is not proven: a header slot is
//! removed ([`proven_slot`]) only when the MAC covers its id. The id is sealed when Touch ID
//! is enabled, carried by every later seal while the stored MAC verifies, and adopted from
//! the Keychain item at a Touch ID unlock ([`adopt_slot`]); an id the MAC does not cover is
//! never sealed. A version 1 entry reads as unsealed (one password unlock, no text).

use std::time::{SystemTime, UNIX_EPOCH};

use ciborium::Value;
use crossbeam_channel::Receiver;
use serde::{Deserialize, Serialize};
use vault_core::format::{RECORD_HASH_VERSION, record_hash};
use vault_core::{SlotKind, UnlockedVault, Uuid};
use vault_sync::{SyncEvent, SyncedVault};

use super::AppState;
use super::local::{self, LocalSession, LocalTag, PasswordChangedMark, Tagged};
use super::touch_id::{TouchAuto, TouchIdPolicy};

/// The message's fixed label (01 §3: names the kind of entry and its version).
pub const LABEL: &str = "vault/touch-policy/v2";

/// The seal version stored in the entry (`seal_version`); any other value reads as unsealed.
pub const SEAL_VERSION: u8 = 2;

/// 32 bytes stored as 64 hex digits (the salt hash, the MAC). Neither is a secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Hex32(pub [u8; 32]);

impl Serialize for Hex32 {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        LocalTag(self.0).serialize(s)
    }
}

impl<'de> Deserialize<'de> for Hex32 {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        LocalTag::deserialize(d).map(|t| Self(t.0))
    }
}

/// The fields the MAC covers, exactly as stored in the entry.
pub struct PolicyMessage<'a> {
    pub vault_id: Uuid,
    pub key_epoch: u64,
    pub last_password_unlock_at: u64,
    pub failed_attempts: u32,
    pub boot_time: Option<u64>,
    pub password_changed: bool,
    pub password_slots: &'a [Uuid],
    pub salt_sha256: &'a [u8; 32],
    /// The enclave slot this Mac enrolled, once proven; `None`: encoded as null.
    pub slot_id: Option<Uuid>,
}

/// Canonical CBOR of `[LABEL, vault_id, key_epoch, last_password_unlock_at, failed_attempts,
/// boot_time or null, password_changed, [password slot ids], sha256(salt), enclave slot id
/// or null]`: definite lengths and shortest integer forms (ciborium's encoder emits both for
/// a `Value` tree), ids as 16-byte strings in the order given.
pub fn encode(m: &PolicyMessage) -> Vec<u8> {
    let bytes = |b: &[u8]| Value::Bytes(b.to_vec());
    let value = Value::Array(vec![
        Value::Text(LABEL.to_owned()),
        bytes(m.vault_id.as_bytes()),
        m.key_epoch.into(),
        m.last_password_unlock_at.into(),
        u64::from(m.failed_attempts).into(),
        m.boot_time.map_or(Value::Null, Value::from),
        Value::Bool(m.password_changed),
        Value::Array(
            m.password_slots
                .iter()
                .map(|id| bytes(id.as_bytes()))
                .collect(),
        ),
        bytes(m.salt_sha256),
        m.slot_id.map_or(Value::Null, |id| bytes(id.as_bytes())),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&value, &mut out).expect("CBOR encoding into a Vec cannot fail");
    out
}

/// SHA-256 of the 32-byte KDF salt, through vault-core's `record_hash` (SHA-256 of its two
/// inputs concatenated): vault-app has no SHA-256 of its own.
pub fn salt_sha256(salt: &[u8; 32]) -> [u8; 32] {
    let (head, tail) = salt.split_at(24);
    let head: &[u8; 24] = head.try_into().expect("24 of 32 bytes");
    record_hash(RECORD_HASH_VERSION, head, tail).expect("hashed from version 4 on")
}

/// The ids of `v`'s `password` slots, sorted.
fn password_slots(v: &UnlockedVault) -> Vec<Uuid> {
    let mut ids: Vec<Uuid> = v
        .slots()
        .filter(|(_, kind)| *kind == SlotKind::Password)
        .map(|(id, _)| id)
        .collect();
    ids.sort_unstable();
    ids
}

/// The message of the stored entry `p` (vault `vault_id`, stored epoch `epoch`); `None`
/// when a sealed field is missing.
fn entry_message(vault_id: Uuid, epoch: u64, p: &TouchIdPolicy) -> Option<Vec<u8>> {
    let (Some(slots), Some(salt)) = (&p.password_slots, p.salt_sha256) else {
        return None;
    };
    Some(encode(&PolicyMessage {
        vault_id,
        key_epoch: epoch,
        last_password_unlock_at: p.last_password_unlock_at,
        failed_attempts: p.sealed_failed_attempts,
        boot_time: p.boot_time,
        password_changed: p.password_changed,
        password_slots: slots,
        salt_sha256: &salt.0,
        slot_id: p.slot_sealed.then_some(p.slot_id),
    }))
}

/// The stored entry carries a version 2 MAC that verifies under `v`'s key.
fn authentic(entry: &Tagged<TouchIdPolicy>, v: &UnlockedVault) -> bool {
    let p = &entry.value;
    let (Some(epoch), Some(mac)) = (entry.epoch, p.mac) else {
        return false;
    };
    p.seal_version == SEAL_VERSION
        && entry_message(v.vault_id(), epoch, p)
            .is_some_and(|msg| v.verify_local_state_mac(&msg, &mac.0))
}

/// The enclave slot id of `entry` when its MAC covers it under `v`'s key: one this Mac
/// sealed. Only such a slot is ever removed from the vault header.
pub(super) fn proven_slot(
    entry: Option<&Tagged<TouchIdPolicy>>,
    v: &UnlockedVault,
) -> Option<Uuid> {
    entry
        .filter(|e| e.value.slot_sealed && authentic(e, v))
        .map(|e| e.value.slot_id)
}

/// After a Touch ID unlock through `slot` (the Keychain item's id, which opened `v`): an
/// authentic entry whose slot id is not yet sealed adopts and seals it. Nothing else of
/// the entry changes (no clock restart). Returns whether `entry` was written.
pub(super) fn adopt_slot(entry: &mut Tagged<TouchIdPolicy>, v: &UnlockedVault, slot: Uuid) -> bool {
    if entry.value.slot_sealed || !authentic(entry, v) {
        return false;
    }
    let Some(epoch) = entry.epoch else {
        return false;
    };
    let p = &mut entry.value;
    p.slot_id = slot;
    p.slot_sealed = true;
    match entry_message(v.vault_id(), epoch, p) {
        Some(msg) => p.mac = Some(Hex32(v.local_state_mac(&msg))),
        None => return false,
    }
    true
}

/// The password slot ids (sorted) and the salt hash of a header: what a seal covers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct HeaderPrint {
    slots: Vec<Uuid>,
    salt: [u8; 32],
}

impl HeaderPrint {
    pub(super) fn of(v: &UnlockedVault) -> Self {
        Self {
            slots: password_slots(v),
            salt: salt_sha256(&v.header().kdf.salt),
        }
    }
}

/// Security review 2026-12-11 L-57: an operation that proves the password and then seals
/// must seal only the header the proof was made against, never one a merge inside the same
/// operation adopted from another Mac. Made before the operation (it subscribes to the
/// vault's events first, as the lock's save does); [`Self::holds`] after it.
pub(crate) struct ProofWatch {
    events: Receiver<SyncEvent>,
    /// The proven password slot ids, when known before the operation.
    slots: Option<Vec<Uuid>>,
    /// The proven header, when it was in memory before the operation.
    print: Option<HeaderPrint>,
}

impl ProofWatch {
    /// Before a password unlock: the password opens the file as the unlock reads it, whose
    /// password slot ids `locked_summary` gives (the salt is not exposed while locked; a
    /// salt-only change is caught by the event, which vault-sync raises for a header with
    /// other password slots or KDF parameters).
    pub(super) fn before_unlock(vault: &SyncedVault) -> Self {
        let mut slots: Vec<Uuid> = vault
            .locked_summary()
            .slots
            .into_iter()
            .filter(|(_, kind)| *kind == SlotKind::Password)
            .map(|(id, _)| id)
            .collect();
        slots.sort_unstable();
        Self {
            events: vault.subscribe(),
            slots: Some(slots),
            print: None,
        }
    }

    /// Before an operation on the unlocked vault that changes neither the password slots
    /// nor the salt itself (enabling Touch ID): the header in memory is the proven one.
    pub(super) fn before_unchanged(vault: &SyncedVault) -> Self {
        Self {
            events: vault.subscribe(),
            slots: None,
            print: vault.vault().map(HeaderPrint::of),
        }
    }

    /// Before an operation whose own edit may change the slots or the salt (Change
    /// Password, Re-calibrate) or that checks the password against the file (Use this vault
    /// on this Mac): only the event of an adopted change is watched.
    pub(super) fn before_events(vault: &SyncedVault) -> Self {
        Self {
            events: vault.subscribe(),
            slots: None,
            print: None,
        }
    }

    /// The proven header, when it was in memory before the operation.
    pub(super) fn print(&self) -> Option<&HeaderPrint> {
        self.print.as_ref()
    }

    /// After the operation: whether `vault`'s header is still the proven one (no adopted
    /// password change among the operation's events, same slot ids and salt as known).
    /// `false` withholds the seal: the stored entry stays as it was.
    pub(super) fn holds(&self, vault: &SyncedVault) -> bool {
        let adopted = self
            .events
            .try_iter()
            .any(|e| e == SyncEvent::PasswordChangedElsewhere);
        let Some(now) = vault.vault().map(HeaderPrint::of) else {
            return false;
        };
        !adopted
            && self.slots.as_ref().is_none_or(|s| *s == now.slots)
            && self.print.as_ref().is_none_or(|p| *p == now)
    }
}

/// The sealed part of an entry, computed while the vault key is in memory.
#[derive(Debug, Clone)]
pub(super) struct Seal {
    at: u64,
    boot: Option<u64>,
    slots: Vec<Uuid>,
    salt: [u8; 32],
    slot: Option<Uuid>,
    mac: [u8; 32],
}

impl Seal {
    /// The seal of a password proof at `at` (Unix seconds) by the unlocked `v`, with the
    /// enclave slot id `slot` (only a proven one: [`proven_slot`], or a slot just enrolled).
    pub(super) fn of(v: &UnlockedVault, at: u64, boot: Option<u64>, slot: Option<Uuid>) -> Self {
        Self::of_header(v, HeaderPrint::of(v), at, boot, slot)
    }

    /// [`Self::of`] for the header `print` the proof was made against, which may no longer
    /// be `v`'s (L-57: an operation's merge adopted another Mac's; the seal then fails that
    /// header at the next Touch ID unlock).
    pub(super) fn of_header(
        v: &UnlockedVault,
        print: HeaderPrint,
        at: u64,
        boot: Option<u64>,
        slot: Option<Uuid>,
    ) -> Self {
        let HeaderPrint { slots, salt } = print;
        let msg = encode(&PolicyMessage {
            vault_id: v.vault_id(),
            key_epoch: v.key_epoch(),
            last_password_unlock_at: at,
            failed_attempts: 0,
            boot_time: boot,
            password_changed: false,
            password_slots: &slots,
            salt_sha256: &salt,
            slot_id: slot,
        });
        Self {
            at,
            boot,
            mac: v.local_state_mac(&msg),
            slots,
            salt,
            slot,
        }
    }

    /// [`Self::of`] carrying the slot id the stored `entry` proves, if any.
    pub(super) fn proof(
        v: &UnlockedVault,
        at: u64,
        boot: Option<u64>,
        entry: Option<&Tagged<TouchIdPolicy>>,
    ) -> Self {
        Self::of(v, at, boot, proven_slot(entry, v))
    }

    /// Writes the seal into `p`: the clock and both counters start again.
    pub(super) fn apply(self, p: &mut TouchIdPolicy) {
        p.last_password_unlock_at = self.at;
        p.failed_touch_attempts = 0;
        p.sealed_failed_attempts = 0;
        p.boot_time = self.boot;
        p.password_changed = false;
        p.password_slots = Some(self.slots);
        p.salt_sha256 = Some(Hex32(self.salt));
        p.seal_version = SEAL_VERSION;
        p.slot_sealed = self.slot.is_some();
        if let Some(slot) = self.slot {
            p.slot_id = slot;
        }
        p.mac = Some(Hex32(self.mac));
    }
}

/// The check of 04 §2 on the stored `entry` against the vault `v` just opened:
/// `Ok` when the MAC verifies and the password slot ids, the salt hash and the key epoch
/// match the header. `Err(owner)`: refused; `owner` is `v`'s session when the entry carries
/// its tag (the requirement may then be persisted), else `None` (the session flag only).
pub(super) fn judge(
    entry: Option<&Tagged<TouchIdPolicy>>,
    v: &UnlockedVault,
) -> Result<(), Option<LocalSession>> {
    let session = LocalSession {
        tag: LocalTag(v.local_state_tag()),
        epoch: v.key_epoch(),
    };
    let Some(entry) = entry else {
        return Err(None);
    };
    let owner = (entry.tag == Some(session.tag)).then_some(session);
    let p = &entry.value;
    let (Some(epoch), Some(slots), Some(salt)) = (entry.epoch, &p.password_slots, p.salt_sha256)
    else {
        return Err(owner);
    };
    let authentic = authentic(entry, v);
    let same_header = epoch == v.key_epoch()
        && *slots == password_slots(v)
        && salt.0 == salt_sha256(&v.header().kdf.salt);
    if authentic && same_header && !p.password_changed {
        Ok(())
    } else {
        Err(owner)
    }
}

pub(super) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl AppState {
    /// The boot time sealed into the entry; `None` when sysctl failed.
    pub(super) fn boot_secs(&self) -> Option<u64> {
        crate::clock::boot_secs(self.boot_time)
    }

    /// A seal for a password proof at `at` by `vault`, if it is unlocked.
    pub(super) fn seal_of(&self, vault: &SyncedVault, at: u64) -> Option<Seal> {
        let entry = self.vault_id.and_then(|id| self.settings.touch_id.get(&id));
        vault
            .vault()
            .map(|v| Seal::proof(v, at, self.boot_secs(), entry))
    }

    /// A password proof just now: this vault's own entry (never another file's) is written
    /// fresh with `seal`. Without one (no key in memory) the entry loses its MAC, so Touch
    /// ID waits for the next password unlock.
    pub(super) fn apply_seal(&mut self, seal: Option<Seal>) {
        if self.touch_foreign() {
            return;
        }
        let Some(p) = self.owned_policy_mut() else {
            return;
        };
        match seal {
            Some(seal) => seal.apply(p),
            None => {
                p.last_password_unlock_at = unix_now();
                p.failed_touch_attempts = 0;
                p.mac = None;
            }
        }
        self.save_policy();
    }

    /// [`Self::apply_seal`] with the open vault, now.
    pub(super) fn password_proven(&mut self) {
        let seal = self
            .vault
            .as_ref()
            .and_then(|v| self.seal_of(v, unix_now()));
        self.apply_seal(seal);
    }

    /// After a successful save: a password change made on this Mac whose own save was
    /// deferred ([`TouchUi::seal_pending`](super::touch_id::TouchUi)) is on disk now, so the
    /// entry is sealed for that header, with the time the password was proven.
    pub(super) fn seal_pending(&mut self) {
        let Some(at) = self.touch.seal_pending else {
            return;
        };
        let Some(vault) = self.vault.as_ref().filter(|v| !v.is_dirty()) else {
            return;
        };
        // L-57: the save may have merged another Mac's password change; the proof was for
        // the header this Mac's change made, so a different one is not sealed (the entry
        // keeps the old seal, which no longer matches: Touch ID waits for the password).
        let proven = self.touch.pending_header.take();
        let same = proven.is_some_and(|p| vault.vault().map(HeaderPrint::of) == Some(p));
        let seal = same.then(|| self.seal_of(vault, at)).flatten();
        self.touch.seal_pending = None;
        if seal.is_some() {
            self.apply_seal(seal);
        }
    }

    /// A Touch ID unlock of vault `id` failed the post-unlock check: the requirement of
    /// 05 §2.2 (its notice, no Touch ID), persisted under `owner` when the entry was that
    /// vault's own; no toast of the attempt stays.
    pub(super) fn touch_refused(&mut self, id: Uuid, owner: Option<LocalSession>) {
        if let Some(owner) = owner
            && local::put(
                &mut self.settings.password_changed,
                id,
                owner,
                PasswordChangedMark {},
            )
        {
            self.save_policy();
        }
        if self.vault_id == Some(id) {
            self.touch.password_required = true;
            self.touch.auto = TouchAuto::Off;
            self.error = None;
        }
        if !self.danger_toast_showing() {
            self.toast = None;
        }
    }
}

/// `p` sealed by `v` as a password unlock at `at` would seal it, tagged as `v`'s own.
#[cfg(test)]
pub(super) fn sealed_entry(
    v: &UnlockedVault,
    mut p: TouchIdPolicy,
    at: u64,
    boot: SystemTime,
) -> Tagged<TouchIdPolicy> {
    let boot = boot.duration_since(UNIX_EPOCH).ok().map(|d| d.as_secs());
    let slot = Some(p.slot_id);
    Seal::of(v, at, boot, slot).apply(&mut p);
    let owner = LocalSession {
        tag: LocalTag(v.local_state_tag()),
        epoch: v.key_epoch(),
    };
    Tagged::new(owner, p)
}

#[cfg(test)]
#[path = "touch_seal_tests.rs"]
mod tests;
