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

use std::time::{SystemTime, UNIX_EPOCH};

use ciborium::Value;
use serde::{Deserialize, Serialize};
use vault_core::format::{RECORD_HASH_VERSION, record_hash};
use vault_core::{SlotKind, UnlockedVault, Uuid};
use vault_sync::SyncedVault;

use super::AppState;
use super::local::{self, LocalSession, LocalTag, PasswordChangedMark, Tagged};
use super::touch_id::{TouchAuto, TouchIdPolicy};

/// The message's fixed label (01 §3: names the kind of entry and its version).
pub const LABEL: &str = "vault/touch-policy/v1";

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
}

/// Canonical CBOR of `[LABEL, vault_id, key_epoch, last_password_unlock_at, failed_attempts,
/// boot_time or null, password_changed, [password slot ids], sha256(salt)]`: definite
/// lengths and shortest integer forms (ciborium's encoder emits both for a `Value` tree),
/// ids as 16-byte strings in the order given.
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

/// The sealed part of an entry, computed while the vault key is in memory.
#[derive(Debug, Clone)]
pub(super) struct Seal {
    at: u64,
    boot: Option<u64>,
    slots: Vec<Uuid>,
    salt: [u8; 32],
    mac: [u8; 32],
}

impl Seal {
    /// The seal of a password proof at `at` (Unix seconds) by the unlocked `v`.
    pub(super) fn of(v: &UnlockedVault, at: u64, boot: Option<u64>) -> Self {
        let (slots, salt) = (password_slots(v), salt_sha256(&v.header().kdf.salt));
        let msg = encode(&PolicyMessage {
            vault_id: v.vault_id(),
            key_epoch: v.key_epoch(),
            last_password_unlock_at: at,
            failed_attempts: 0,
            boot_time: boot,
            password_changed: false,
            password_slots: &slots,
            salt_sha256: &salt,
        });
        Self {
            at,
            boot,
            mac: v.local_state_mac(&msg),
            slots,
            salt,
        }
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
    let (Some(epoch), Some(slots), Some(salt), Some(mac)) =
        (entry.epoch, &p.password_slots, p.salt_sha256, p.mac)
    else {
        return Err(owner);
    };
    let msg = encode(&PolicyMessage {
        vault_id: v.vault_id(),
        key_epoch: epoch,
        last_password_unlock_at: p.last_password_unlock_at,
        failed_attempts: p.sealed_failed_attempts,
        boot_time: p.boot_time,
        password_changed: p.password_changed,
        password_slots: slots,
        salt_sha256: &salt.0,
    });
    let authentic = v.verify_local_state_mac(&msg, &mac.0);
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
        self.boot_time
            .duration_since(UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs())
            .filter(|&s| s > 0)
    }

    /// A seal for a password proof at `at` by `vault`, if it is unlocked.
    pub(super) fn seal_of(&self, vault: &SyncedVault, at: u64) -> Option<Seal> {
        vault.vault().map(|v| Seal::of(v, at, self.boot_secs()))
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
        let Some(seal) = self
            .vault
            .as_ref()
            .filter(|v| !v.is_dirty())
            .and_then(|v| self.seal_of(v, at))
        else {
            return;
        };
        self.touch.seal_pending = None;
        self.apply_seal(Some(seal));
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
    Seal::of(v, at, boot).apply(&mut p);
    let owner = LocalSession {
        tag: LocalTag(v.local_state_tag()),
        epoch: v.key_epoch(),
    };
    Tagged::new(owner, p)
}

#[cfg(test)]
#[path = "touch_seal_tests.rs"]
mod tests;
