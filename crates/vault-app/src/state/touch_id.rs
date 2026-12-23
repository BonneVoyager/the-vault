//! Touch ID enrollment, unlock and policy (specs/04-macos.md §2; specs/05-ui.md §2.2, §2.5).
//!
//! Per vault, `settings.json` keeps a [`TouchIdPolicy`] (no secrets): the enclave slot id,
//! when Touch ID was enabled, the last master-password unlock and the failed Touch ID
//! attempts since. Touch ID is offered only while the policy allows it:
//! - the Mac has not restarted since the last master-password unlock (`boot_time`),
//! - that unlock is less than 7 days old and not more than [`FUTURE_SKEW`] in the future,
//! - fewer than 5 Touch ID attempts failed since,
//! - the enrollment is not stale (fingerprints changed, slot gone).
//!
//! A stale enrollment is removed (Keychain item, Secure Enclave key, enclave slot) right
//! after the next successful master-password unlock, on the unlock's background thread.
//!
//! The policy entry carries the tag of the vault that enrolled (L-39, `local.rs`). Before an
//! unlock it is a hint only: a failed Touch ID attempt may count towards the 5-failure rule,
//! but never marks the enrollment stale or schedules the Keychain item for deletion; the
//! attempt only stops Touch ID being offered again in this session. Staleness is decided
//! after a master-password unlock of the vault the entry belongs to: the slot-gone check
//! against that vault's own header, a biometry change the system reported, a missing
//! Keychain item. Another file with the same vault id never reads, resets, removes or
//! re-enrolls this Mac's Touch ID setup.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use gpui::{Context, SharedString};
use rand::RngCore as _;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use vault_core::{SecretString, SecretVec, SlotKind, Uuid, VaultError};
use vault_macos::MacError;
use vault_sync::{DiskFormat, SyncError, SyncEvent, SyncedVault};

use super::local::{self, Claim, LocalSession, LocalTag, Tagged, claim};
use super::security::Failure;
use super::touch_seal::{self, Hex32};
use super::{AppState, Busy, Navigation, Outcome, Toast};
use crate::biometric::Biometrics;

/// Master password required again after this long.
pub const PASSWORD_MAX_AGE: Duration = Duration::from_secs(7 * 24 * 60 * 60);
/// Master password required again after this many failed Touch ID attempts.
pub const MAX_TOUCH_FAILURES: u32 = 5;
/// How far in the future `last_password_unlock_at` may lie (clock skew, e.g. an NTP step
/// back right after a password unlock) before the policy treats it as tampered or bogus and
/// requires the master password. Without this bound a future timestamp would pass the
/// reboot rule and have age 0 forever (security review 2026-11-26, M-03).
pub const FUTURE_SKEW: Duration = Duration::from_secs(5 * 60);

/// Toast when a merge took away this Mac's enclave slot.
pub const SLOT_GONE: &str = "Another device changed this vault's keys, so Touch ID must be set up \
                             again in Settings \u{25b8} Security.";

/// Toast when Touch ID is temporarily unavailable (lid closed, ...); the enrollment stays.
pub const TOUCH_UNAVAILABLE: &str =
    "Touch ID isn't available right now; enter your master password";

/// The unlock card's line for a file below the current format (I-27): informational.
pub const UPGRADE_NOTICE: &str = "Enter your master password once to upgrade this vault.";

/// Settings ▸ Security: an open vault still below the current format (its upgrade failed).
pub const UPGRADE_FIRST: &str = "Touch ID is available after this vault is upgraded. Lock Vault \
                                 and unlock it with your master password.";

/// A supported version below [`vault_core::FORMAT_VERSION`] (newer and damaged files are
/// handled elsewhere).
fn below_current(version: u16) -> bool {
    (vault_core::format::MIN_FORMAT_VERSION..vault_core::FORMAT_VERSION).contains(&version)
}

/// Persisted per vault in `settings.json` under `touch_id.<vault_id>`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct TouchIdPolicy {
    /// The enclave key slot this Mac added.
    pub slot_id: Uuid,
    /// Unix seconds.
    pub enrolled_at: u64,
    /// Unix seconds of the last successful master-password unlock. Sealed.
    pub last_password_unlock_at: u64,
    /// Failed Touch ID attempts since the seal: counted without a key, outside the MAC.
    pub failed_touch_attempts: u32,
    /// Fingerprints changed or the slot is gone: removed after the next password unlock.
    pub stale: bool,
    /// The sealed fields of 04 §2 ("Authenticated policy entry", `touch_seal.rs`). Each
    /// one that does not parse reads as absent (an unsealed entry: password required).
    /// Failed attempts at the seal (0); the policy counts this plus the running count.
    #[serde(deserialize_with = "super::lenient")]
    pub sealed_failed_attempts: u32,
    /// Boot time (Unix seconds) the seal was written under; `None`: sysctl failed.
    #[serde(
        deserialize_with = "super::lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub boot_time: Option<u64>,
    /// Always false when sealed (a password unlock clears the requirement).
    #[serde(deserialize_with = "super::lenient")]
    pub password_changed: bool,
    /// The header's `password` slot ids at the seal, sorted.
    #[serde(
        deserialize_with = "super::lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub password_slots: Option<Vec<Uuid>>,
    /// SHA-256 of the header's KDF salt at the seal.
    #[serde(
        deserialize_with = "super::lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub salt_sha256: Option<Hex32>,
    /// The seal's layout ([`touch_seal::SEAL_VERSION`]); an older one (or none) reads as
    /// unsealed. Not in the MAC: a wrong value only makes the MAC fail.
    #[serde(deserialize_with = "super::lenient")]
    pub seal_version: u8,
    /// `slot_id` is sealed (covered by the MAC). False until it is proven: enabled here,
    /// or adopted from the Keychain item at a Touch ID unlock (finding 78).
    #[serde(deserialize_with = "super::lenient")]
    pub slot_sealed: bool,
    /// `local_state_mac` over [`touch_seal::encode`] of the sealed fields.
    #[serde(
        deserialize_with = "super::lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub mac: Option<Hex32>,
}

impl TouchIdPolicy {
    /// Carries everything the post-unlock check needs: an entry without it (an older
    /// build's, or edited) is not offered before the next password unlock seals it.
    fn sealed(&self) -> bool {
        self.mac.is_some()
            && self.seal_version == touch_seal::SEAL_VERSION
            && self.password_slots.is_some()
            && self.salt_sha256.is_some()
            && !self.password_changed
    }

    /// The count behind the 5-failures rule: the sealed baseline plus the running count.
    fn failures(&self) -> u32 {
        self.sealed_failed_attempts
            .saturating_add(self.failed_touch_attempts)
    }
}

/// Why Touch ID is not offered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TouchDenied {
    NotEnrolled,
    Stale,
    Rebooted,
    Expired,
    TooManyFailures,
}

impl TouchDenied {
    /// Hint under the password field on the unlock screen.
    pub fn hint(self) -> Option<&'static str> {
        match self {
            Self::NotEnrolled => None,
            Self::Stale => Some(
                "Touch ID must be set up again. Enter your master password, then turn it on \
                 in Settings.",
            ),
            Self::Rebooted => Some("Enter your master password. It is required after a restart."),
            Self::Expired => Some("Enter your master password. It is required every 7 days."),
            Self::TooManyFailures => {
                Some("Enter your master password. It is required after 5 failed Touch ID attempts.")
            }
        }
    }
}

/// When the unlock screen should start Touch ID by itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TouchAuto {
    #[default]
    Off,
    /// The vault was just opened: start when the unlock screen appears.
    OnAppear,
    /// The vault was locked: start when the window is next activated, not right away
    /// (a ⌘L or auto-lock must not pop the Touch ID sheet at once).
    OnActivation,
}

/// Session-only Touch ID state.
#[derive(Debug, Default)]
pub struct TouchUi {
    /// `Biometrics::available`, refreshed on open and when the settings sheet opens.
    pub available: bool,
    /// The Keychain item for this vault exists and a policy entry describes it.
    pub enrolled: bool,
    pub auto: TouchAuto,
    /// A Touch ID unlock in this session found that the Keychain item's KEK opens no slot
    /// of the file (L-39: possibly another file with this id). Touch ID is not offered
    /// again until a master-password unlock; nothing is written.
    pub suspect: bool,
    /// The system reported a biometry change in this session: the setup is removed after
    /// the next master-password unlock of the vault it belongs to.
    pub biometry_changed: bool,
    /// The session was locked because the master password changed on another Mac: the
    /// next unlock is by password (no Touch ID button, no automatic prompt). The persisted
    /// twin is `Settings::password_changed`; this one covers a session that may not write
    /// it (another file's entries, L-39). Cleared by a password unlock and a vault switch.
    pub password_required: bool,
    /// A password change on this Mac whose save was deferred (Unix seconds of the proof):
    /// the entry is sealed for the new header once a save has written it (04 §2).
    pub seal_pending: Option<u64>,
    /// The header that deferred change made (L-57): the pending seal is written only for it.
    pub(super) pending_header: Option<super::touch_seal::HeaderPrint>,
    /// An automatic prompt came due while the lock's save ran (L-55): it runs when the
    /// save is done, if the policy allows then.
    pub auto_after_lock: bool,
    /// The vault file's format label as last read while locked (`SyncedVault::disk_format`:
    /// on open, at lock, when the file changed while locked, every tick while unknown).
    /// Touch ID is offered only for a known current version (I-27, owner decision
    /// 2026-12-05). `None`: not read yet.
    pub disk_format: Option<DiskFormat>,
}

/// The Touch ID sheet's reason line for the vault whose package stem is `name`: a file
/// name from disk, so cleaned and cut as `disk_name` does (security review 2026-11-28 I-26).
fn touch_reason(name: &str) -> String {
    format!(
        "Unlock {}",
        crate::text::sanitize_line(name, super::sync::DISK_NAME_MAX)
    )
}

fn unix(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Unenrolls (this Mac's Keychain item and enclave key) and, when the entry's MAC proves
/// the slot id (`slot`, [`touch_seal::proven_slot`]), removes that slot from the unlocked
/// `vault` and saves. An unproven id never touches the header (finding 78: it may name
/// another Mac's slot); the orphan slot is dropped by the next upgrade or key replacement.
fn remove_enrollment(
    vault: &mut SyncedVault,
    bio: &dyn Biometrics,
    vault_id: Uuid,
    slot: Option<Uuid>,
) -> Result<(), SyncError> {
    if let Err(e) = bio.unenroll(vault_id) {
        // The slot still goes: a leftover Keychain item can no longer open anything.
        eprintln!("vault: could not remove the Touch ID Keychain item: {e}");
    }
    let Some(slot) = slot else {
        return Ok(());
    };
    let present = vault.vault().is_some_and(|v| {
        v.slots()
            .any(|(id, kind)| id == slot && kind == SlotKind::Enclave)
    });
    if !present {
        return Ok(());
    }
    vault.edit(|v| v.remove_slot(slot, crate::text::now_millis()))??;
    vault.save()
}

/// Whether an `unlock_with_kek` failure means the enrollment no longer fits this vault:
/// the KEK opens no slot (`WrongPassword`) or the slot is gone (`Malformed("no such
/// slot ..")`, e.g. the key was rotated on another Mac), or the slot's kind is unknown to
/// this build (`NoUsableSlot`, rewritten by a newer version). Integrity and I/O errors are not
/// the enrollment's fault and leave it alone.
pub(super) fn kek_error_is_stale(e: &SyncError) -> bool {
    match e {
        // Our slot's kind is unknown to this build (a newer version rewrote it): the
        // enrollment is unusable here, while the password slot may still work.
        SyncError::Vault(VaultError::WrongPassword | VaultError::NoUsableSlot) => true,
        SyncError::Vault(VaultError::Malformed(m)) => m.starts_with("no such slot"),
        _ => false,
    }
}

/// The stored Touch ID entry as a password unlock starts, judged on the unlock thread once
/// the vault is open (L-39).
pub(super) struct TouchCheck {
    vault_id: Option<Uuid>,
    policy: Option<PolicyCheck>,
    /// The session of this open vault's previous unlock.
    prev: Option<LocalSession>,
    /// The stored entry, for the MAC that proves its slot id (finding 78).
    entry: Option<Tagged<TouchIdPolicy>>,
}

#[derive(Clone, Copy)]
struct PolicyCheck {
    slot: Uuid,
    tag: Option<LocalTag>,
    /// Marked stale, the Keychain item is missing, or the system reported a biometry change
    /// in this session.
    stale: bool,
    /// A Touch ID attempt in this session found no slot its KEK opens ([`TouchUi::suspect`]):
    /// stale if the vault's own header has no enclave slot of that id either.
    suspect: bool,
}

impl TouchCheck {
    fn claim(&self, session: Option<LocalSession>) -> Option<Claim> {
        let p = self.policy?;
        Some(claim(p.tag, session?, self.prev, true))
    }

    /// Whether the unlocked vault (`session`) may remove this vault id's Keychain item: a
    /// Touch ID entry is stored and it is this vault's (its tag, an in-session re-claim, or
    /// an untagged entry this unlock adopts). With no entry the item, if any, is not this
    /// session's to remove (security review 2026-12-04 I-31).
    pub(super) fn may_unenroll(&self, session: Option<LocalSession>) -> bool {
        self.claim(session).is_some_and(Claim::owns)
    }

    /// Whether the stored setup's enclave slot is in `vault`'s session header (false
    /// without a setup or a session).
    pub(super) fn slot_in(&self, vault: &SyncedVault) -> bool {
        self.policy.is_some_and(|p| {
            vault.vault().is_some_and(|v| {
                v.slots()
                    .any(|(id, kind)| id == p.slot && kind == SlotKind::Enclave)
            })
        })
    }
}

/// Runs on the unlock thread after a successful password unlock: removes a stale enrollment
/// if the entry belongs to the vault just opened (`session`).
pub(super) fn clean_stale(
    vault: &mut SyncedVault,
    bio: &dyn Biometrics,
    check: &TouchCheck,
    session: Option<LocalSession>,
) -> Option<Result<(), String>> {
    let p = check.policy?;
    let gone = || {
        !vault.vault().is_some_and(|v| {
            v.slots()
                .any(|(id, kind)| id == p.slot && kind == SlotKind::Enclave)
        })
    };
    if !check.claim(session)?.owns() || !(p.stale || p.suspect && gone()) {
        return None;
    }
    let proven = touch_seal::proven_slot(check.entry.as_ref(), vault.vault()?);
    Some(remove_enrollment(vault, bio, check.vault_id?, proven).map_err(|e| e.to_string()))
}

impl AppState {
    /// The stored policy for this vault id, whoever it belongs to: a hint, for the unlock
    /// screen (whether to offer Touch ID) and the failed-attempt counter.
    pub(super) fn policy(&self) -> Option<&TouchIdPolicy> {
        self.settings
            .touch_id
            .get(&self.vault_id?)
            .map(|t| &t.value)
    }

    /// The policy if it belongs to the vault this session unlocked.
    pub(super) fn owned_policy(&self) -> Option<&TouchIdPolicy> {
        local::owned(&self.settings.touch_id, self.vault_id?, self.local_tag())
    }

    pub(super) fn owned_policy_mut(&mut self) -> Option<&mut TouchIdPolicy> {
        let (id, tag) = (self.vault_id?, self.local_tag());
        local::owned_mut(&mut self.settings.touch_id, id, tag)
    }

    pub(super) fn save_policy(&self) {
        self.write_settings();
    }

    /// Re-reads availability and enrollment for the current vault. Cheap: no prompt.
    pub(super) fn refresh_touch(&mut self) {
        if self.locked {
            self.refresh_format();
        }
        self.touch.available = self.biometrics.available();
        // `is_enrolled` reports any Keychain error as "not enrolled". That self-heals: the
        // policy entry then counts as stale and the next password unlock removes the slot,
        // after which Touch ID can be turned on again.
        self.touch.enrolled = match self.vault_id {
            Some(id) => self.policy().is_some() && self.biometrics.is_enrolled(id),
            None => false,
        };
    }

    /// Re-reads the vault file's format label while locked (vault-sync's 6-byte read: no
    /// link followed, never blocks, never downloads). Unlocked, the header decides; a vault
    /// inside a task keeps the last value until it is back.
    pub(super) fn refresh_format(&mut self) {
        if !self.locked {
            return;
        }
        if let Some(vault) = self.vault.as_ref() {
            self.touch.disk_format = Some(vault.disk_format());
        }
    }

    /// The format version that decides Touch ID: the open vault's header while unlocked,
    /// else the file's label as last read (`None`: unknown, unreadable, not a vault file).
    fn format_version(&self) -> Option<u16> {
        match self.unlocked_vault() {
            Some(v) => Some(v.header().format_version),
            None => match self.touch.disk_format {
                Some(DiskFormat::Version(v)) => Some(v),
                _ => None,
            },
        }
    }

    /// The vault is below the current format: no Touch ID until a master-password unlock
    /// upgrades it (I-27); the card says so.
    pub fn upgrade_required(&self) -> bool {
        self.format_version().is_some_and(below_current)
    }

    /// Whether the unlock screen may offer Touch ID now.
    pub fn touch_policy(&self) -> Result<(), TouchDenied> {
        // Only for a file known to be at the current format (I-27). Before anything else,
        // so no hint either: an old file has the card's own line, and an unknown, newer or
        // damaged one keeps its existing handling.
        if self.format_version() != Some(vault_core::FORMAT_VERSION) {
            return Err(TouchDenied::NotEnrolled);
        }
        let policy = self.policy().ok_or(TouchDenied::NotEnrolled)?;
        if policy.stale || self.touch.suspect || self.touch.biometry_changed {
            return Err(TouchDenied::Stale);
        }
        // The unlock card's status line already asks for the new password.
        // An unsealed entry (an older build's): one silent password unlock seals it (04 §2).
        if self.password_unlock_required() || !policy.sealed() {
            return Err(TouchDenied::NotEnrolled);
        }
        if !self.touch.enrolled {
            return Err(TouchDenied::NotEnrolled);
        }
        // `boot_time` is UNIX_EPOCH when sysctl failed: fail closed, as if rebooted.
        if self.boot_time == UNIX_EPOCH || policy.last_password_unlock_at < unix(self.boot_time) {
            return Err(TouchDenied::Rebooted);
        }
        let now = unix(SystemTime::now());
        // A password unlock "in the future" beyond the skew allowance is an edited
        // settings.json or a clock that was ahead and has been corrected: fail closed.
        if policy.last_password_unlock_at > now.saturating_add(FUTURE_SKEW.as_secs()) {
            return Err(TouchDenied::Expired);
        }
        let age = now.saturating_sub(policy.last_password_unlock_at);
        if age > PASSWORD_MAX_AGE.as_secs() {
            return Err(TouchDenied::Expired);
        }
        if policy.failures() >= MAX_TOUCH_FAILURES {
            return Err(TouchDenied::TooManyFailures);
        }
        Ok(())
    }

    /// Why "Use Touch ID" in Settings cannot be turned on, if it cannot.
    pub fn touch_enable_blocker(&self) -> Option<&'static str> {
        if !self.touch.available {
            Some("Touch ID is not available on this Mac")
        } else if self.locked {
            Some("Unlock the vault first")
        } else if self.upgrade_required() {
            Some(UPGRADE_FIRST)
        } else if self.unlocked_with_password_at.is_none() {
            Some("Lock and unlock once with your master password first")
        } else if self.local_foreign() {
            // One Keychain item per vault id, and a session of another file's id writes no
            // local state at all (L-39): the user chooses "Use this vault on this Mac" first.
            Some(local::TOUCH_ID_FOREIGN)
        } else {
            None
        }
    }

    /// Touch ID is on for this vault (the Settings toggle).
    pub fn touch_enabled(&self) -> bool {
        self.touch.enrolled && self.owned_policy().is_some_and(|p| !p.stale)
    }

    /// This vault's own Touch ID setup is marked stale (the Settings row's caption).
    pub fn touch_stale(&self) -> bool {
        self.owned_policy().is_some_and(|p| p.stale)
    }

    /// The stored Touch ID entry, for the password unlock about to start.
    pub(super) fn touch_check(&self) -> TouchCheck {
        let policy = self
            .vault_id
            .and_then(|id| self.settings.touch_id.get(&id))
            .map(|t| PolicyCheck {
                slot: t.slot_id,
                tag: t.tag,
                stale: t.stale || !self.touch.enrolled || self.touch.biometry_changed,
                suspect: self.touch.suspect,
            });
        TouchCheck {
            vault_id: self.vault_id,
            policy,
            prev: self.local,
            entry: self
                .vault_id
                .and_then(|id| self.settings.touch_id.get(&id).cloned()),
        }
    }

    /// The master password changed on another Mac since this Mac last unlocked the open
    /// vault with it: the next unlock is by password only. Before an unlock any entry of the
    /// vault id counts (a hint, failing closed).
    pub fn password_unlock_required(&self) -> bool {
        self.touch.password_required
            || self
                .vault_id
                .is_some_and(|id| self.settings.password_changed.contains_key(&id))
    }

    /// `PasswordChangedElsewhere`: requires a password unlock, for this session and,
    /// when this session may write its entries, persisted for the vault.
    pub(super) fn require_password_unlock(&mut self) {
        self.touch.password_required = true;
        self.touch.auto = TouchAuto::Off;
        if let (Some(id), Some(owner)) = (self.vault_id, self.write_owner())
            && local::owned(&self.settings.password_changed, id, Some(owner.tag)).is_none()
            && local::put(
                &mut self.settings.password_changed,
                id,
                owner,
                local::PasswordChangedMark {},
            )
        {
            self.save_policy();
        }
    }

    /// A master-password unlock: the requirement is met. Only this vault's own entry goes
    /// (another file's stays, L-39).
    fn clear_password_unlock_required(&mut self) {
        self.touch.password_required = false;
        let tag = self.local_tag();
        if let Some(id) = self.vault_id
            && local::remove_owned(&mut self.settings.password_changed, id, tag)
        {
            self.save_policy();
        }
    }

    /// A master-password unlock (or create) succeeded. `session`: this session is now
    /// password-unlocked (false when a lock won the race).
    pub(super) fn password_unlocked(&mut self, session: bool, proven: bool) {
        if session {
            self.unlocked_with_password_at = Some(Instant::now());
        }
        self.clear_password_unlock_required();
        // Another file's setup keeps its clock, its failure count and this session's
        // reasons not to offer it (L-39).
        if self.touch_foreign() {
            return;
        }
        self.touch.suspect = false;
        self.touch.biometry_changed = false;
        // Sealed under the key still in memory (04 §2): callers run this before any lock.
        // Not when the unlock adopted another Mac's header (L-57): the entry keeps the seal
        // it had, which that header fails.
        if proven {
            self.password_proven();
        }
    }

    /// The stale enrollment was removed on the unlock thread.
    pub(super) fn stale_cleaned(&mut self, result: Option<Result<(), String>>) {
        match result {
            None => {}
            Some(Ok(())) => {
                let tag = self.local_tag();
                if let Some(id) = self.vault_id
                    && local::remove_owned(&mut self.settings.touch_id, id, tag)
                {
                    self.save_policy();
                }
                self.touch.enrolled = false;
                self.set_toast(Toast::window(
                    "Touch ID was turned off for this vault. Turn it on again in Settings \u{25b8} Security.",
                ));
            }
            Some(Err(e)) => {
                self.set_toast(Toast::window(format!(
                    "Could not remove the old Touch ID setup: {}",
                    super::error_text(&e)
                )));
            }
        }
    }

    /// After a merge (watcher, pre-write, conflicted copy) or an unlock, which merges too:
    /// the header merge (03 §5) may have replaced our slot set with another device's, so the
    /// enclave slot this Mac enrolled can be gone (removed or rotated away over there).
    /// "Enrolled on this device" is re-derived from the live slot ids; a missing slot marks
    /// the policy stale, the same state a fingerprint change leads to. Another device's new
    /// enclave slot changes nothing here. True when the enrollment just went stale.
    pub(super) fn recheck_touch_slot(&mut self) -> bool {
        // Only this vault's own setup, against its own header (L-39).
        let Some(slot) = self.owned_policy().filter(|p| !p.stale).map(|p| p.slot_id) else {
            return false;
        };
        let Some(vault) = self.unlocked_vault() else {
            return false;
        };
        if vault
            .slots()
            .any(|(id, kind)| id == slot && kind == SlotKind::Enclave)
        {
            return false;
        }
        self.mark_stale();
        true
    }

    /// Unlocked only: marks this vault's own setup stale.
    fn mark_stale(&mut self) {
        if let Some(p) = self.owned_policy_mut() {
            p.stale = true;
            self.save_policy();
        }
    }

    /// The one write to a policy entry before an unlock (L-39): the counter behind the
    /// 5-failed-attempts rule, whichever file the attempt was made on. Reset only by a
    /// password unlock of the vault the entry belongs to.
    fn count_touch_failure(&mut self) {
        let Some(id) = self.vault_id else {
            return;
        };
        if let Some(p) = self.settings.touch_id.get_mut(&id) {
            p.failed_touch_attempts = p.failed_touch_attempts.saturating_add(1);
            self.save_policy();
        }
    }

    /// Unlock screen: starts Touch ID when `auto` says so. `activated`: called from a
    /// window activation rather than the screen appearing.
    pub fn auto_touch_unlock(&mut self, activated: bool, cx: &mut Context<Self>) {
        let go = match self.touch.auto {
            TouchAuto::Off => false,
            TouchAuto::OnAppear => true,
            TouchAuto::OnActivation => activated,
        };
        // The lock's save holds the vault: kept for when it is back, not consumed.
        if go && self.busy == Some(Busy::Locking) {
            self.touch.auto_after_lock = true;
            return;
        }
        if go && self.unlock_blocked.is_none() {
            self.touch.auto = TouchAuto::Off;
            self.touch_unlock(cx);
        }
    }

    /// "Unlock with Touch ID".
    pub fn touch_unlock(&mut self, cx: &mut Context<Self>) {
        // A newer-version vault: the unlock card has no Touch ID button (05 §2.2).
        if self.busy.is_some()
            || !self.locked
            || self.unlock_blocked.is_some()
            || self.touch_policy().is_err()
        {
            return;
        }
        let Some(vault_id) = self.vault_id else {
            return;
        };
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        super::local_backups::unclaimed(&mut vault);
        let bio = self.biometrics.clone();
        let reason = touch_reason(&self.vault_name());
        // The entry the policy above just passed: what the post-unlock check verifies.
        let entry = self.settings.touch_id.get(&vault_id).cloned();
        self.run_bg_timed(
            Busy::TouchUnlocking,
            cx,
            move || {
                let mut refused = None;
                let mut old = None;
                let mut used = None;
                let result = bio.unlock(vault_id, &reason).map(|(slot, kek)| {
                    used = Some(slot);
                    // 04 §2: judged on exactly the vault this unlock opened, before
                    // vault-sync merges a conflicted copy, cleans up, writes or announces
                    // anything; refused, the session stays locked.
                    let check = |v: &vault_core::UnlockedVault| {
                        // The file turned old-format after the card's check (I-27).
                        let version = v.header().format_version;
                        if below_current(version) {
                            old = Some(version);
                            return false;
                        }
                        match touch_seal::judge(entry.as_ref(), v) {
                            Ok(()) => true,
                            Err(owner) => {
                                refused = Some(owner);
                                false
                            }
                        }
                    };
                    match vault.unlock_with_kek_checked(slot, &kek, check) {
                        Err(SyncError::UnlockRefused) if refused.is_some() || old.is_some() => {
                            Ok(())
                        }
                        other => other,
                    }
                });
                (vault, result, refused, old, used)
            },
            |(_, result, refused, old, _)| {
                refused.is_none() && old.is_none() && matches!(result, Ok(Ok(())))
            },
            move |this, (mut vault, result, refused, old, used), outcome, cx| {
                if let Some(version) = old {
                    // Never unlocked; nothing counted, nothing removed: the card now asks
                    // for the password that upgrades the file.
                    if outcome != Outcome::Closed {
                        this.vault = Some(vault);
                        if this.vault_id == Some(vault_id) {
                            this.touch.disk_format = Some(DiskFormat::Version(version));
                            this.touch.auto = TouchAuto::Off;
                        }
                    }
                    return;
                }
                if let Some(owner) = refused {
                    // Never unlocked: nothing of it was merged, written or shown.
                    if outcome != Outcome::Closed {
                        this.vault = Some(vault);
                    }
                    this.touch_refused(vault_id, owner);
                    return;
                }
                if outcome == Outcome::Closed {
                    this.report_lock(None, &super::lock_vault(&mut vault));
                    return;
                }
                let unlocked = matches!(result, Ok(Ok(())));
                this.touch_unlock_result(result);
                let session = super::local_of(&vault);
                match (outcome, unlocked) {
                    (Outcome::Fresh, true) => {
                        this.vault = Some(vault);
                        this.claim_local(session, false);
                        this.adopt_touch_slot(used);
                        // The unlock may have merged a conflicted copy that carries a
                        // password change (the check passed on the primary's header): its
                        // event is handled before anything is shown.
                        let queued = this.drain_sync_events();
                        if queued.contains(&SyncEvent::PasswordChangedElsewhere) {
                            // Every event in order, as on the locked screen (the screen
                            // never left it); this one records the requirement.
                            for event in queued {
                                this.handle_sync_event(event, cx);
                            }
                            // A merge's "updated" toast means nothing here.
                            if !this.danger_toast_showing() {
                                this.toast = None;
                            }
                            // Through the normal lock: a vault the merge left dirty (its
                            // write-back failed) is saved or kept like any other.
                            this.lock(cx);
                            return;
                        }
                        this.unlocked_cx(cx);
                        this.end_unlock_toasts();
                        for event in queued {
                            this.handle_sync_event(event, cx);
                        }
                    }
                    (_, true) => {
                        this.vault = Some(vault);
                        // Claimed first, so the lock keeps unsaved state in the right folder.
                        this.claim_local(session, false);
                        if let Some(vault) = this.vault.as_mut() {
                            let lock = super::lock_vault(vault);
                            this.report_lock(None, &lock);
                        }
                    }
                    (_, false) => this.vault = Some(vault),
                }
            },
        );
    }

    /// Reports a Touch ID unlock's failure, if it failed. A vault this build cannot unlock
    /// blocks the card as on the password path (05 §2.2); a slot it cannot read is checked
    /// first and still counts as a stale enrollment.
    fn touch_unlock_result(&mut self, result: Result<Result<(), SyncError>, MacError>) {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(SyncError::KeyMismatch)) => {
                self.error = Some(
                    "This vault's key changed on another Mac. Enter your master password.".into(),
                );
            }
            // The KEK opens no slot of this file: the setup may no longer fit this vault,
            // or this file is not the vault it belongs to (L-39). Decided after the next
            // password unlock, against the vault's own header; until then not offered.
            Ok(Err(e)) if kek_error_is_stale(&e) => {
                self.touch.suspect = true;
                self.error = TouchDenied::Stale.hint().map(SharedString::from);
            }
            Ok(Err(e)) if let Some(blocked) = super::unlock_blocked(&e) => {
                self.unlock_blocked = Some(blocked);
            }
            // Tampered, unreadable, ...: say so; the enrollment is fine.
            Ok(Err(e)) => self.error = Some(super::error_message(&e).into()),
            Err(MacError::UserCancelled) => {}
            // Sensor temporarily unreachable (lid closed, ...): the enrollment is
            // fine and this is not a failed attempt.
            Err(MacError::NotAvailable) => {
                self.set_toast(Toast::window(TOUCH_UNAVAILABLE));
            }
            // Removed after the next password unlock of the vault it belongs to.
            Err(MacError::BiometryChanged) => {
                self.touch.biometry_changed = true;
                self.set_toast(Toast::window(
                    "Touch ID enrollment is no longer valid; enter your master password",
                ));
            }
            Err(e) => {
                self.count_touch_failure();
                self.set_toast(Toast::window(format!(
                    "Touch ID failed: {}",
                    super::error_text(&e)
                )));
            }
        }
    }

    /// Settings toggle on: add an enclave slot, save, enroll the KEK; undo the slot if
    /// enrolling fails.
    pub fn enable_touch_id(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.touch_enable_blocker().is_some() {
            return;
        }
        // L-65: a save may have adopted another Mac's password change whose event is
        // still queued (a receiver cannot be peeked): handle the queue first, as the next
        // tick would. That event locks, and the blocker above then refuses.
        self.poll_sync(cx);
        if self.busy.is_some() || self.touch_enable_blocker().is_some() {
            return;
        }
        let (Some(vault_id), Some(owner)) = (self.vault_id, self.write_owner()) else {
            return;
        };
        if !self.guard(Navigation::Security, cx) {
            self.settings_open = false;
            cx.notify();
            return;
        }
        let Some(mut vault) = self.take_vault() else {
            return;
        };
        let bio = self.biometrics.clone();
        let password_at = self
            .unlocked_with_password_at
            .and_then(|i| SystemTime::now().checked_sub(i.elapsed()))
            .unwrap_or_else(SystemTime::now);
        self.run_bg(
            Busy::EnablingTouchId,
            cx,
            move || {
                // L-57: enroll's save may merge another Mac's password change.
                let watch = touch_seal::ProofWatch::before_unchanged(&vault);
                let result = enroll(&mut vault, &*bio, vault_id);
                // The header this session's password proved, kept when the save adopted
                // another Mac's: the seal is made for it, so it fails the adopted one.
                let adopted = (!watch.holds(&vault)).then(|| watch.print().cloned());
                (vault, result, adopted)
            },
            move |this, (mut vault, result, adopted), outcome| {
                // The slot is on disk and the Keychain item exists whatever happened
                // meanwhile, so the policy entry is written even if the vault was closed:
                // keyed by the captured id and tagged with the captured tag, it is found
                // again when that vault reopens.
                if let Ok(slot_id) = &result {
                    let now = unix(SystemTime::now());
                    let mut policy = TouchIdPolicy {
                        slot_id: *slot_id,
                        enrolled_at: now,
                        last_password_unlock_at: unix(password_at),
                        ..TouchIdPolicy::default()
                    };
                    // Sealed as of this session's password unlock (04 §2), with the slot
                    // just enrolled: proven by this step (finding 78). When the save adopted
                    // another Mac's header (L-57), for the header proven before it (none
                    // known: unsealed), so the next Touch ID unlock asks for the password.
                    let boot = this.boot_secs();
                    if let Some(v) = vault.vault() {
                        let at = unix(password_at);
                        let seal = match adopted {
                            None => Some(touch_seal::Seal::of(v, at, boot, Some(*slot_id))),
                            Some(print) => print.map(|print| {
                                touch_seal::Seal::of_header(v, print, at, boot, Some(*slot_id))
                            }),
                        };
                        if let Some(seal) = seal {
                            seal.apply(&mut policy);
                        }
                    }
                    if local::put(&mut this.settings.touch_id, vault_id, owner, policy) {
                        this.save_policy();
                    }
                }
                if outcome == Outcome::Closed {
                    this.report_lock(None, &super::lock_vault(&mut vault));
                    return;
                }
                match result {
                    Ok(_) => {
                        this.touch.enrolled = true;
                        this.record_save(Ok(()));
                        this.set_toast(Toast::window("Touch ID turned on"));
                    }
                    Err(EnrollError { message, unsaved }) => {
                        if let Some(e) = unsaved {
                            // The slot removal is only in memory; autosave retries it.
                            this.record_save(Err(e));
                        }
                        this.set_toast(Toast::window(message));
                    }
                }
                if outcome == Outcome::Locked {
                    this.report_lock(None, &super::lock_vault(&mut vault));
                }
                this.vault = Some(vault);
            },
        );
    }

    /// Settings toggle off, after the master password prompt: unenroll, remove the slot,
    /// save.
    pub fn disable_touch_id(&mut self, password: SecretString, cx: &mut Context<Self>) {
        let Some(vault_id) = self.vault_id.filter(|_| self.owned_policy().is_some()) else {
            return;
        };
        let entry = self.settings.touch_id.get(&vault_id).cloned();
        let tag = self.local_tag();
        let bio = self.biometrics.clone();
        self.security_task(
            Busy::DisablingTouchId,
            cx,
            move |vault| {
                // While unlocked, `unlock` checks the password against the LockedVault held
                // in memory (re-read first if the file changed) and keeps the in-memory
                // vault; if another Mac re-keyed the file it adopts that key and merges.
                vault.unlock(&password).map_err(Failure::refused)?;
                // Only a slot id this Mac sealed leaves the header (finding 78).
                let slot = vault
                    .vault()
                    .and_then(|v| touch_seal::proven_slot(entry.as_ref(), v));
                remove_enrollment(vault, &*bio, vault_id, slot).map_err(Failure::Save)
            },
            move |this| {
                // The check above may have adopted a key rotated elsewhere: the entry then
                // carries this session's new tag (`claim_local` ran first).
                let tag = if this.vault_id == Some(vault_id) {
                    this.local_tag()
                } else {
                    tag
                };
                if local::remove_owned(&mut this.settings.touch_id, vault_id, tag) {
                    this.save_policy();
                }
                if this.vault_id == Some(vault_id) {
                    this.touch.enrolled = false;
                }
                "Touch ID turned off".into()
            },
        );
    }

    /// A Touch ID unlock through the Keychain item's `slot` opened this vault: this vault's
    /// own entry, authentic but without a sealed slot id (sealed before finding 78's fix),
    /// seals that id now.
    fn adopt_touch_slot(&mut self, slot: Option<Uuid>) {
        let tag = self.local_tag();
        let (Some(slot), Some(id), Some(_)) = (slot, self.vault_id, tag) else {
            return;
        };
        if self.touch_foreign() {
            return;
        }
        let Some(v) = self.vault.as_ref().and_then(SyncedVault::vault) else {
            return;
        };
        let Some(entry) = self.settings.touch_id.get_mut(&id).filter(|e| e.tag == tag) else {
            return;
        };
        if touch_seal::adopt_slot(entry, v, slot) {
            self.save_policy();
        }
    }

    /// The format was upgraded: core dropped every enclave slot, so forget ours (never
    /// another file's entry, L-39).
    pub(super) fn touch_rotated(&mut self) {
        let tag = self.local_tag();
        if let Some(id) = self.vault_id
            && local::remove_owned(&mut self.settings.touch_id, id, tag)
        {
            self.save_policy();
        }
        // The Keychain item went with the upgrade unless another file's setup holds it.
        if !self.touch_foreign() {
            self.touch.enrolled = false;
        }
    }
}

/// Enabling failed. `unsaved`: the slot was taken out again but that could not be saved.
struct EnrollError {
    message: String,
    unsaved: Option<SyncError>,
}

/// Background half of enabling: fresh KEK, slot, save, Keychain.
fn enroll(
    vault: &mut SyncedVault,
    bio: &dyn Biometrics,
    vault_id: Uuid,
) -> Result<Uuid, EnrollError> {
    let mut bytes = vec![0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    // Zeroized when dropped at the end of this function.
    let kek = SecretVec::new(bytes);
    // The fallible form: a header already at vault-core's slot cap (a planted old file)
    // is refused, never a panic.
    let slot = vault
        .edit(|v| v.try_add_enclave_slot(&kek, crate::text::now_millis()))
        .map_err(|e| EnrollError {
            message: super::error_text(&e),
            unsaved: None,
        })?
        .map_err(|e| EnrollError {
            message: format!("Could not enable Touch ID: {}", super::error_text(&e)),
            unsaved: None,
        })?;
    let fail = |vault: &mut SyncedVault, message: String| {
        let _ = vault.edit(|v| v.remove_slot(slot, crate::text::now_millis()));
        EnrollError {
            message,
            unsaved: vault.save().err(),
        }
    };
    if let Err(e) = vault.save() {
        return Err(fail(
            vault,
            format!("Could not save the vault: {}", super::error_text(&e)),
        ));
    }
    if let Err(e) = bio.enroll(vault_id, &kek, slot) {
        return Err(fail(
            vault,
            format!("Touch ID could not be turned on: {}", super::error_text(&e)),
        ));
    }
    Ok(slot)
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use gpui::{AppContext as _, Entity, TestAppContext};
    use vault_core::{Item, KdfParams, LockedVault};
    use vault_sync::{NoopHooks, SyncEvent};

    use super::*;
    use crate::biometric::fake::{Call, FakeBiometrics};
    use crate::state::Screen;

    const PW: &str = "correct horse";

    /// I-26: the package stem reaches the system sheet cleaned and cut like `disk_name`.
    #[test]
    fn touch_reason_is_sanitised_and_cut() {
        assert_eq!(touch_reason("Personal"), "Unlock Personal");
        assert_eq!(
            touch_reason("a\u{202e}b\nc\u{200b}"),
            "Unlock a\u{fffd}b\u{fffd}c\u{fffd}"
        );
        let long = touch_reason(&"x".repeat(200));
        // 60 characters, then the ellipsis.
        assert_eq!(long.chars().count(), "Unlock ".len() + 61, "{long}");
        assert!(long.ends_with('\u{2026}'), "{long}");
    }

    fn secret(s: &str) -> SecretString {
        SecretString::new(s.to_owned())
    }

    fn make_vault(dir: &Path) -> PathBuf {
        let path = dir.join("t.vault");
        let mut vault = SyncedVault::create(
            &path,
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        let device = vault.device_id();
        vault
            .edit(|v| v.insert(Item::new("GitHub", device, 1), 1))
            .unwrap();
        vault.save().unwrap();
        path
    }

    /// A state with the fake, the vault opened and unlocked with the password.
    fn setup(
        dir: &Path,
        cx: &mut TestAppContext,
    ) -> (Entity<AppState>, Arc<FakeBiometrics>, PathBuf) {
        let path = make_vault(dir);
        let bio = FakeBiometrics::new();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let (b, p) = (bio.clone(), path.clone());
        state.update(cx, |s, cx| {
            s.set_biometrics(b);
            s.open_vault(p, cx);
        });
        cx.run_until_parked();
        password_unlock(&state, PW, cx);
        state.read_with(cx, |s, _| assert!(!s.locked));
        (state, bio, path)
    }

    fn password_unlock(state: &Entity<AppState>, pw: &str, cx: &mut TestAppContext) {
        state.update(cx, |s, cx| s.unlock(secret(pw), cx));
        cx.run_until_parked();
    }

    fn enable(state: &Entity<AppState>, cx: &mut TestAppContext) {
        state.update(cx, |s, cx| s.enable_touch_id(cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| assert!(s.touch_enabled(), "{:?}", s.toast));
    }

    fn lock(state: &Entity<AppState>, cx: &mut TestAppContext) {
        state.update(cx, |s, cx| s.lock(cx));
    }

    fn enclave_slots_on_disk(path: &Path) -> Vec<Uuid> {
        LockedVault::parse(&std::fs::read(path.join("vault.bin")).unwrap())
            .unwrap()
            .slots()
            .filter(|(_, k)| *k == SlotKind::Enclave)
            .map(|(id, _)| id)
            .collect()
    }

    fn slots_stamp_on_disk(path: &Path) -> u64 {
        LockedVault::parse(&std::fs::read(path.join("vault.bin")).unwrap())
            .unwrap()
            .header()
            .slots_stamp()
    }

    fn policy(state: &Entity<AppState>, cx: &mut TestAppContext) -> Option<TouchIdPolicy> {
        state.read_with(cx, |s, _| s.policy().cloned())
    }

    #[gpui::test]
    fn enable_adds_slot_enrolls_and_records_policy(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        let stamp_before = slots_stamp_on_disk(&path);
        enable(&state, cx);
        let slots = enclave_slots_on_disk(&path);
        assert_eq!(slots.len(), 1, "slot saved to disk");
        assert!(
            slots_stamp_on_disk(&path) > stamp_before,
            "saved at once with a newer slots_modified_at (03 §5)"
        );
        assert_eq!(bio.calls(), vec![Call::Enroll(vault_id, slots[0])]);
        let p = policy(&state, cx).unwrap();
        assert_eq!(p.slot_id, slots[0]);
        assert!(p.enrolled_at > 0 && p.last_password_unlock_at > 0);
        assert_eq!(p.failed_touch_attempts, 0);
        // settings.json form: keyed by vault id, no secrets.
        let json = state.read_with(cx, |s, _| serde_json::to_string(&s.settings).unwrap());
        assert!(json.contains(&vault_id.to_string()), "{json}");
    }

    #[gpui::test]
    fn enroll_failure_removes_the_slot(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        bio.with(|i| i.next_enroll_error = Some(MacError::Keychain(-34018)));
        state.update(cx, |s, cx| s.enable_touch_id(cx));
        cx.run_until_parked();
        assert!(enclave_slots_on_disk(&path).is_empty());
        state.read_with(cx, |s, _| {
            assert!(!s.touch_enabled());
            assert!(s.policy().is_none());
            assert!(
                s.toast
                    .as_ref()
                    .unwrap()
                    .message
                    .contains("could not be turned on")
            );
        });
    }

    #[gpui::test]
    fn touch_unlock_uses_the_enclave_kek(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, _) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        state.update(cx, |s, cx| {
            assert_eq!(s.touch_policy(), Ok(()));
            assert_eq!(s.touch.auto, TouchAuto::OnActivation);
            // Appearing after a lock does not start Touch ID; activation does.
            s.auto_touch_unlock(false, cx);
            assert!(s.busy.is_none());
            s.auto_touch_unlock(true, cx);
            assert_eq!(s.busy, Some(Busy::TouchUnlocking));
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(!s.locked);
            assert_eq!(s.screen, Screen::Main);
            assert_eq!(s.item_count(), 1);
            assert!(
                s.touch_enable_blocker().is_some(),
                "a Touch ID session cannot enable Touch ID"
            );
        });
        assert!(
            bio.calls()
                .iter()
                .any(|c| matches!(c, Call::Unlock(_, r) if r == "Unlock t"))
        );
    }

    /// I-02: a Touch ID unlock records the anchor and flags a rolled-back file like the
    /// password path.
    #[gpui::test]
    fn touch_unlock_records_and_checks_the_freshness_anchor(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, path) = setup(dir.path(), cx);
        enable(&state, cx);
        let file = path.join("vault.bin");
        let old = std::fs::read(&file).unwrap();
        let touch = |state: &Entity<AppState>, cx: &mut TestAppContext| {
            lock(state, cx);
            state.update(cx, |s, cx| {
                s.toast = None;
                s.touch_unlock(cx);
            });
            cx.run_until_parked();
            state.read_with(cx, |s, _| assert!(!s.locked, "{:?}", s.error));
        };
        let anchor = |state: &Entity<AppState>, cx: &mut TestAppContext| {
            state.read_with(cx, |s, _| {
                s.settings.freshness_seen[&s.vault_id.unwrap()].value
            })
        };
        state.update(cx, |s, _| s.settings.freshness_seen.clear());
        touch(&state, cx);
        let on_disk = state.read_with(cx, |s, _| {
            s.vault.as_ref().unwrap().on_disk_freshness().unwrap()
        });
        assert_eq!(
            anchor(&state, cx),
            crate::state::FreshnessSeen::of(&on_disk)
        );

        // A newer state saved here, then the file put back to the copy with the slot.
        state.update(cx, |s, cx| {
            let vault = s.vault.as_mut().unwrap();
            let (device, now) = (vault.device_id(), crate::text::now_millis());
            vault
                .edit(|v| v.insert(Item::new("Newer", device, now), now))
                .unwrap();
            s.save_now(cx);
        });
        let seen = anchor(&state, cx);
        lock(&state, cx);
        std::fs::write(path.join(".planted"), &old).unwrap();
        std::fs::rename(path.join(".planted"), &file).unwrap();
        touch(&state, cx);
        state.read_with(cx, |s, _| {
            // L-37: the persistent strip, no toast.
            assert!(s.stale_strip());
            assert_eq!(s.item_count(), 1);
        });
        assert_eq!(anchor(&state, cx), seen, "never lowered");
    }

    /// A blocked unlock card (05 §2.2) is the only thing stopping Touch ID here: the
    /// enrollment and policy are fine. Manual and automatic attempts both wait, and the
    /// automatic trigger stays pending.
    #[gpui::test]
    fn blocked_unlock_holds_back_touch_id(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, _) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        let unlock_calls = || {
            bio.calls()
                .iter()
                .filter(|c| matches!(c, Call::Unlock(..)))
                .count()
        };
        let before = unlock_calls();
        state.update(cx, |s, cx| {
            assert_eq!(s.touch_policy(), Ok(()), "only the block stands in the way");
            s.unlock_blocked = Some(crate::state::UnlockBlocked::NewerVersion);
            s.touch_unlock(cx);
            assert!(s.busy.is_none(), "manual Touch ID held back");
            s.touch.auto = TouchAuto::OnAppear;
            s.auto_touch_unlock(false, cx);
            assert!(s.busy.is_none(), "automatic Touch ID held back");
            assert!(matches!(s.touch.auto, TouchAuto::OnAppear), "trigger kept");
        });
        cx.run_until_parked();
        assert_eq!(unlock_calls(), before, "no Touch ID prompt");
        // Without the block the kept trigger fires.
        state.update(cx, |s, cx| {
            s.unlock_blocked = None;
            s.auto_touch_unlock(false, cx);
            assert_eq!(s.busy, Some(Busy::TouchUnlocking));
        });
        cx.run_until_parked();
        assert_eq!(unlock_calls(), before + 1);
    }

    #[gpui::test]
    fn touch_unlock_holds_the_minimum(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, _) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        let ms = Duration::from_millis(1);
        state.update(cx, |s, _| s.unlock_hold = super::super::MIN_UNLOCK_HOLD);
        state.update(cx, |s, cx| s.touch_unlock(cx));
        // The fake Touch ID answers at once; the result waits for the hold, less the
        // 150 ms main-screen fade that follows it (05 §2.2).
        cx.executor().advance_clock(350 * ms - ms);
        state.read_with(cx, |s, _| {
            assert_eq!(s.busy, Some(Busy::TouchUnlocking), "held");
            assert!(s.locked && s.unlock_finish.is_some());
        });
        cx.executor().advance_clock(ms);
        state.read_with(cx, |s, _| {
            assert!(s.busy.is_none() && !s.locked && s.unlock_finish.is_none());
            assert_eq!(s.screen, Screen::Main);
        });
    }

    #[gpui::test]
    fn policy_gates_deny(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, _) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        let now = unix(SystemTime::now());

        // Rebooted since the last password unlock.
        state.update(cx, |s, _| {
            s.boot_time = SystemTime::now() + Duration::from_secs(60);
            assert_eq!(s.touch_policy(), Err(TouchDenied::Rebooted));
            // Booted long ago, so only the age rule can deny below.
            s.boot_time = SystemTime::now() - Duration::from_secs(30 * 24 * 3600);
            assert_eq!(s.touch_policy(), Ok(()));
            // sysctl failed: fail closed.
            s.boot_time = UNIX_EPOCH;
            assert_eq!(s.touch_policy(), Err(TouchDenied::Rebooted));
            // Booted long ago, so only the age rule can deny below.
            s.boot_time = SystemTime::now() - Duration::from_secs(30 * 24 * 3600);
        });
        // Password unlock older than 7 days.
        state.update(cx, |s, _| {
            s.owned_policy_mut().unwrap().last_password_unlock_at = now - 8 * 24 * 3600;
            assert_eq!(s.touch_policy(), Err(TouchDenied::Expired));
            s.owned_policy_mut().unwrap().last_password_unlock_at = now - 6 * 24 * 3600;
            assert_eq!(s.touch_policy(), Ok(()));
        });
        // A password unlock in the future (edited settings.json, corrected clock): denied
        // beyond the skew allowance, allowed just within it.
        let skew = FUTURE_SKEW.as_secs();
        state.update(cx, |s, _| {
            s.owned_policy_mut().unwrap().last_password_unlock_at = now + 365 * 24 * 3600;
            assert_eq!(s.touch_policy(), Err(TouchDenied::Expired));
            s.owned_policy_mut().unwrap().last_password_unlock_at = u64::MAX;
            assert_eq!(s.touch_policy(), Err(TouchDenied::Expired));
            s.owned_policy_mut().unwrap().last_password_unlock_at = now + skew + 60;
            assert_eq!(s.touch_policy(), Err(TouchDenied::Expired));
            // `now` was read before this block, so a few seconds of test time only move
            // the value further inside the allowance.
            s.owned_policy_mut().unwrap().last_password_unlock_at = now + skew - 60;
            assert_eq!(s.touch_policy(), Ok(()));
            // Zero (or anything before boot) is implausible: the reboot rule denies it.
            s.owned_policy_mut().unwrap().last_password_unlock_at = 0;
            assert_eq!(s.touch_policy(), Err(TouchDenied::Rebooted));
            s.owned_policy_mut().unwrap().last_password_unlock_at = now;
            assert_eq!(s.touch_policy(), Ok(()));
        });
        // Five failed attempts, counted from real failures; a cancel is not one.
        bio.with(|i| i.next_unlock_error = Some(MacError::UserCancelled));
        state.update(cx, |s, cx| s.touch_unlock(cx));
        cx.run_until_parked();
        for _ in 0..MAX_TOUCH_FAILURES {
            bio.with(|i| i.next_unlock_error = Some(MacError::Other("no match".into())));
            state.update(cx, |s, cx| s.touch_unlock(cx));
            cx.run_until_parked();
        }
        state.read_with(cx, |s, _| {
            assert!(s.locked);
            assert_eq!(
                s.policy().unwrap().failed_touch_attempts,
                MAX_TOUCH_FAILURES
            );
            assert_eq!(s.touch_policy(), Err(TouchDenied::TooManyFailures));
        });
        let unlock_calls = || {
            bio.calls()
                .iter()
                .filter(|c| matches!(c, Call::Unlock(..)))
                .count()
        };
        let before = unlock_calls();
        state.update(cx, |s, cx| s.touch_unlock(cx));
        cx.run_until_parked();
        assert_eq!(unlock_calls(), before, "denied: no prompt");
        // The master password resets the counter.
        password_unlock(&state, PW, cx);
        state.read_with(cx, |s, _| {
            assert_eq!(s.policy().unwrap().failed_touch_attempts, 0);
            assert!(s.touch_enable_blocker().is_none());
        });
    }

    #[gpui::test]
    fn biometry_change_unenrolls_after_next_password_unlock(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        enable(&state, cx);
        lock(&state, cx);
        bio.with(|i| i.next_unlock_error = Some(MacError::BiometryChanged));
        state.update(cx, |s, cx| s.touch_unlock(cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.locked);
            assert!(
                s.toast
                    .as_ref()
                    .unwrap()
                    .message
                    .contains("no longer valid")
            );
            assert_eq!(s.touch_policy(), Err(TouchDenied::Stale));
            // L-39: nothing is written before an unlock; the session remembers.
            assert!(!s.policy().unwrap().stale);
            assert!(s.touch.biometry_changed);
        });
        assert_eq!(enclave_slots_on_disk(&path).len(), 1);

        password_unlock(&state, PW, cx);
        assert!(bio.calls().contains(&Call::Unenroll(vault_id)));
        assert!(enclave_slots_on_disk(&path).is_empty(), "slot removed");
        state.read_with(cx, |s, _| {
            assert!(!s.locked);
            assert!(s.policy().is_none());
            assert!(!s.touch_enabled());
            assert!(s.touch_enable_blocker().is_none(), "can be turned on again");
        });
    }

    #[gpui::test]
    fn unavailable_sensor_keeps_the_enrollment(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        let before = policy(&state, cx).unwrap().last_password_unlock_at;
        bio.with(|i| i.next_unlock_error = Some(MacError::NotAvailable));
        state.update(cx, |s, cx| s.touch_unlock(cx));
        cx.run_until_parked();
        assert_eq!(toast(&state, cx).as_deref(), Some(TOUCH_UNAVAILABLE));
        state.read_with(cx, |s, _| {
            assert!(s.locked);
            let p = s.policy().unwrap();
            assert!(!p.stale);
            assert_eq!(p.failed_touch_attempts, 0);
            assert_eq!(p.last_password_unlock_at, before);
            assert_eq!(s.touch_policy(), Ok(()));
        });
        assert_eq!(enclave_slots_on_disk(&path).len(), 1);
        // The sensor is back: Touch ID unlocks with the same enrollment.
        state.update(cx, |s, cx| s.touch_unlock(cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| assert!(!s.locked));
    }

    #[gpui::test]
    fn disable_needs_the_password_and_removes_the_slot(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        enable(&state, cx);
        state.update(cx, |s, cx| s.disable_touch_id(secret("wrong"), cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert_eq!(
                s.security.error.as_deref(),
                Some("The master password is wrong.")
            );
            assert!(s.touch_enabled());
        });
        assert_eq!(enclave_slots_on_disk(&path).len(), 1);

        state.update(cx, |s, cx| s.disable_touch_id(secret(PW), cx));
        cx.run_until_parked();
        assert!(enclave_slots_on_disk(&path).is_empty());
        assert!(bio.calls().contains(&Call::Unenroll(vault_id)));
        state.read_with(cx, |s, _| {
            assert!(!s.touch_enabled());
            assert!(s.policy().is_none());
            assert!(!s.locked);
        });
    }

    #[gpui::test]
    fn rotate_clears_the_enrollment(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        enable(&state, cx);
        state.update(cx, |s, cx| s.rotate_key(secret(PW), cx));
        cx.run_until_parked();
        assert!(enclave_slots_on_disk(&path).is_empty());
        assert!(bio.calls().contains(&Call::Unenroll(vault_id)));
        state.read_with(cx, |s, _| {
            assert!(s.policy().is_none());
            assert!(!s.touch_enabled());
            assert!(s.toast.as_ref().unwrap().message.contains("enabled again"));
        });
    }

    /// Ticks the app (watcher poll + events) until `done` holds; false after 20 s.
    fn wait_for(
        state: &Entity<AppState>,
        cx: &mut TestAppContext,
        done: impl Fn(&AppState) -> bool,
    ) -> bool {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(20) {
            state.update(cx, |s, cx| s.tick(0.0, cx));
            if state.read_with(cx, |s, _| done(s)) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        false
    }

    /// A second device on the same file, opened after this Mac's last slot change so its
    /// own slot changes carry the newer `slots_modified_at` and win the header merge.
    fn other_device(path: &Path) -> SyncedVault {
        let mut other = SyncedVault::open(path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        other.unlock(&secret(PW)).unwrap();
        other
    }

    fn toast(state: &Entity<AppState>, cx: &mut TestAppContext) -> Option<String> {
        state.read_with(cx, |s, _| s.toast.as_ref().map(|t| t.message.to_string()))
    }

    #[gpui::test]
    fn merge_that_removes_our_slot_marks_the_enrollment_stale(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        enable(&state, cx);
        let ours = policy(&state, cx).unwrap().slot_id;
        let mut other = other_device(&path);

        // B enrolls its own Mac: a new enclave slot arrives; ours is still there.
        let kek = SecretVec::new(vec![7u8; 32]);
        let theirs = other
            .edit(|v| v.try_add_enclave_slot(&kek, crate::text::now_millis()))
            .unwrap()
            .unwrap();
        other.save().unwrap();
        assert!(wait_for(&state, cx, |s| {
            s.unlocked_vault()
                .is_some_and(|v| v.slots().any(|(id, _)| id == theirs))
        }));
        state.read_with(cx, |s, _| {
            assert!(s.touch_enabled(), "another Mac's slot leaves ours alone");
            assert!(!s.policy().unwrap().stale);
        });

        // B removes our slot (it turned this Mac's Touch ID off, or re-keyed).
        other
            .edit(|v| v.remove_slot(ours, crate::text::now_millis()))
            .unwrap()
            .unwrap();
        other.save().unwrap();
        assert!(wait_for(&state, cx, |s| s
            .policy()
            .is_some_and(|p| p.stale)));
        state.read_with(cx, |s, _| {
            assert!(!s.touch_enabled(), "Settings shows Touch ID off");
            assert_eq!(s.touch_policy(), Err(TouchDenied::Stale));
            assert!(
                !s.unlocked_vault()
                    .unwrap()
                    .slots()
                    .any(|(id, _)| id == ours),
                "B's slot set replaced ours"
            );
        });
        assert_eq!(toast(&state, cx).as_deref(), Some(SLOT_GONE));

        // Locked: the unlock screen shows the "set up again" hint; the next password unlock
        // removes the leftover Keychain item and forgets the policy.
        lock(&state, cx);
        state.read_with(cx, |s, _| {
            assert_eq!(s.touch_policy(), Err(TouchDenied::Stale));
        });
        password_unlock(&state, PW, cx);
        assert!(bio.calls().contains(&Call::Unenroll(vault_id)));
        state.read_with(cx, |s, _| {
            assert!(s.policy().is_none());
            assert!(!s.touch_enabled());
        });
        assert_eq!(enclave_slots_on_disk(&path), vec![theirs]);
    }

    #[gpui::test]
    fn unlock_that_merges_away_our_slot_marks_the_enrollment_stale(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _bio, path) = setup(dir.path(), cx);
        enable(&state, cx);
        let ours = policy(&state, cx).unwrap().slot_id;
        lock(&state, cx);
        let mut other = other_device(&path);
        other
            .edit(|v| v.remove_slot(ours, crate::text::now_millis()))
            .unwrap()
            .unwrap();
        other.save().unwrap();
        password_unlock(&state, PW, cx);
        state.read_with(cx, |s, _| {
            assert!(!s.locked);
            assert!(s.policy().unwrap().stale);
            assert!(!s.touch_enabled());
        });
        assert_eq!(toast(&state, cx).as_deref(), Some(SLOT_GONE));
    }

    #[gpui::test]
    fn conflict_absorbed_rechecks_the_slot(cx: &mut TestAppContext) {
        // Unchanged merge: no conflict toast, but the slot is still re-checked.
        merged_conflict_rechecks_the_slot(
            |path| vault_sync::SyncEvent::ConflictAbsorbed {
                path,
                report: Default::default(),
            },
            cx,
        );
    }

    #[gpui::test]
    fn waiting_for_blobs_rechecks_the_slot(cx: &mut TestAppContext) {
        merged_conflict_rechecks_the_slot(
            |path| vault_sync::SyncEvent::WaitingForBlobs {
                path,
                report: Default::default(),
            },
            cx,
        );
    }

    fn merged_conflict_rechecks_the_slot(
        event: fn(PathBuf) -> vault_sync::SyncEvent,
        cx: &mut TestAppContext,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _bio, _path) = setup(dir.path(), cx);
        enable(&state, cx);
        let ours = policy(&state, cx).unwrap().slot_id;
        // What absorbing a conflicted copy with a newer slot set does to the header.
        state.update(cx, |s, _| {
            s.vault
                .as_mut()
                .unwrap()
                .edit(|v| v.remove_slot(ours, crate::text::now_millis()))
                .unwrap()
                .unwrap();
        });
        let copy = dir.path().join("t (conflict).vault");
        state.update(cx, |s, cx| {
            s.handle_sync_event(event(copy), cx);
        });
        state.read_with(cx, |s, _| assert!(s.policy().unwrap().stale));
        assert_eq!(toast(&state, cx).as_deref(), Some(SLOT_GONE));
    }

    #[test]
    fn only_kek_mismatches_are_stale() {
        use vault_core::TamperKind;
        assert!(kek_error_is_stale(&SyncError::Vault(
            VaultError::WrongPassword
        )));
        assert!(kek_error_is_stale(&SyncError::Vault(
            VaultError::NoUsableSlot
        )));
        assert!(kek_error_is_stale(&SyncError::Vault(
            VaultError::Malformed(format!("no such slot {}", Uuid::new_v4()))
        )));
        assert!(!kek_error_is_stale(&SyncError::Vault(
            VaultError::Malformed("bad header".into())
        )));
        let tampered = SyncError::Vault(VaultError::Tampered(TamperKind::Item(Uuid::nil())));
        assert!(!kek_error_is_stale(&tampered));
        assert!(!kek_error_is_stale(&SyncError::KeyMismatch));
    }

    /// Reopens `path` locked in a new state sharing `bio` and `settings`.
    fn reopen_locked(
        path: &Path,
        bio: &Arc<FakeBiometrics>,
        settings: crate::state::Settings,
        cx: &mut TestAppContext,
    ) -> Entity<AppState> {
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let (b, p) = (bio.clone(), path.to_owned());
        state.update(cx, |s, cx| {
            s.settings = settings;
            s.set_biometrics(b);
            s.open_vault(p, cx);
            // Keep the automatic attempt out of the way; tests start Touch ID themselves.
            s.touch.auto = TouchAuto::Off;
        });
        cx.run_until_parked();
        state.update(cx, |s, _| s.touch.auto = TouchAuto::Off);
        state
    }

    #[gpui::test]
    fn tampered_file_is_reported_and_keeps_the_enrollment(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        enable(&state, cx);
        let settings = state.read_with(cx, |s, _| s.settings.clone());
        state.update(cx, |s, cx| s.close_vault(cx));
        // Flip the last byte (inside the final AEAD tag).
        let mut bytes = std::fs::read(path.join("vault.bin")).unwrap();
        *bytes.last_mut().unwrap() ^= 0x01;
        std::fs::write(path.join("vault.bin"), bytes).unwrap();

        let state = reopen_locked(&path, &bio, settings, cx);
        state.update(cx, |s, cx| s.touch_unlock(cx));
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.locked);
            let error = s.error.as_deref().unwrap_or_default();
            assert!(error.contains("integrity"), "{error}");
            let p = s.policy().unwrap();
            assert!(!p.stale, "a damaged file is not the enrollment's fault");
            assert_eq!(p.failed_touch_attempts, 0);
            assert_eq!(s.touch_policy(), Ok(()));
        });
    }

    /// Bug hunt 2026-11-21 N3: a Touch ID unlock that reports a newer format blocks the
    /// card like the password path, without an error, a failed attempt or a stale mark;
    /// `NoUsableSlot` (our slot rewritten by a newer version) stays a stale enrollment.
    #[gpui::test]
    fn touch_unlock_newer_version_blocks_the_card(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, _) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        state.update(cx, |s, _| {
            let newer = VaultError::UnsupportedVersion(vault_core::FORMAT_VERSION + 1);
            s.touch_unlock_result(Ok(Err(SyncError::Vault(newer))));
            assert_eq!(
                s.unlock_blocked,
                Some(crate::state::UnlockBlocked::NewerVersion)
            );
            assert!(s.error.is_none() && s.toast.is_none());
            let p = s.policy().unwrap();
            assert!(!p.stale);
            assert_eq!(p.failed_touch_attempts, 0);

            s.unlock_blocked = None;
            s.touch_unlock_result(Ok(Err(SyncError::Vault(VaultError::NoUsableSlot))));
            assert_eq!(s.unlock_blocked, None, "a stale slot, not a blocked vault");
            assert_eq!(s.touch_policy(), Err(TouchDenied::Stale));
            assert_eq!(s.error.as_deref(), TouchDenied::Stale.hint());
            assert!(
                !s.policy().unwrap().stale,
                "decided after a password unlock"
            );
        });
    }

    /// L-39: a KEK that opens no slot of the file stops Touch ID being offered in this
    /// session but marks nothing: the file may be another one with this id.
    #[gpui::test]
    fn wrong_kek_or_missing_slot_is_not_offered_again(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        enable(&state, cx);
        let settings = state.read_with(cx, |s, _| s.settings.clone());
        state.update(cx, |s, cx| s.close_vault(cx));

        for corrupt in [
            |e: &mut (Uuid, Vec<u8>)| e.1[0] ^= 0xff,
            |e: &mut (Uuid, Vec<u8>)| e.0 = Uuid::new_v4(),
        ] {
            let saved = bio.with(|i| i.enrolled[&vault_id].clone());
            bio.with(|i| corrupt(i.enrolled.get_mut(&vault_id).unwrap()));
            let state = reopen_locked(&path, &bio, settings.clone(), cx);
            state.update(cx, |s, cx| s.touch_unlock(cx));
            cx.run_until_parked();
            state.read_with(cx, |s, _| {
                assert!(s.locked);
                assert_eq!(s.touch_policy(), Err(TouchDenied::Stale));
                assert_eq!(s.error.as_deref(), TouchDenied::Stale.hint());
                assert!(
                    !s.policy().unwrap().stale,
                    "nothing written before an unlock"
                );
            });
            bio.with(|i| i.enrolled.insert(vault_id, saved));
        }
    }

    #[gpui::test]
    fn enable_closed_midway_still_records_the_policy(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        let vault_id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        state.update(cx, |s, cx| {
            s.enable_touch_id(cx);
            assert_eq!(s.busy, Some(Busy::EnablingTouchId));
            s.close_vault(cx);
        });
        cx.run_until_parked();
        let slots = enclave_slots_on_disk(&path);
        assert_eq!(slots.len(), 1);
        assert!(bio.calls().contains(&Call::Enroll(vault_id, slots[0])));
        let settings = state.read_with(cx, |s, _| {
            assert!(s.vault.is_none());
            assert_eq!(s.settings.touch_id[&vault_id].slot_id, slots[0]);
            s.settings.clone()
        });
        // Reopening finds the enrollment, so it can be used (or cleaned up) later.
        let state = reopen_locked(&path, &bio, settings, cx);
        state.read_with(cx, |s, _| {
            assert!(s.touch.enrolled);
            assert_eq!(s.touch_policy(), Ok(()));
        });
    }

    const PW2: &str = "a different password";

    /// Another Mac changes the master password (fresh salt, as the app's Change Password).
    fn other_mac_changes_password(path: &Path) {
        let mut other = other_device(path);
        other
            .edit(|v| {
                let kdf = KdfParams {
                    salt: KdfParams::recommended().salt,
                    ..v.header().kdf.clone()
                };
                v.change_password(&secret(PW), &secret(PW2), kdf, crate::text::now_millis())
            })
            .unwrap()
            .unwrap();
        other.save().unwrap();
    }

    fn notice(state: &Entity<AppState>, cx: &mut TestAppContext) -> Option<&'static str> {
        state.read_with(cx, |s, _| s.unlock_notice())
    }

    /// Owner decision 2026-12-04: a merge that adopts another Mac's password change locks
    /// this Mac through the normal lock (the unsaved edit is saved), asks for the new
    /// password, and does not offer Touch ID for that one unlock.
    #[gpui::test]
    fn password_changed_elsewhere_locks_and_asks_for_the_new_password(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        enable(&state, cx);
        // An edit not saved yet (the autosave timer has not fired).
        state.update(cx, |s, cx| {
            let id = s.unlocked_vault().unwrap().items().next().unwrap().id;
            s.vault
                .as_mut()
                .unwrap()
                .edit(|v| {
                    v.update(id, crate::text::now_millis(), |it| {
                        it.title = "Edited".into()
                    })
                })
                .unwrap()
                .unwrap();
            s.vault_changed();
            s.schedule_autosave(cx);
        });
        other_mac_changes_password(&path);
        assert!(wait_for(&state, cx, |s| s.locked), "locked by the event");
        state.update(cx, |s, cx| {
            assert_eq!(s.screen, Screen::Unlock);
            assert_eq!(
                s.unlock_notice(),
                Some(super::super::sync::PASSWORD_CHANGED_ELSEWHERE)
            );
            assert!(s.toast.is_none(), "no merge toast on the unlock screen");
            assert!(s.touch_policy().is_err(), "no Touch ID button");
            assert_eq!(s.touch.auto, TouchAuto::Off);
            s.auto_touch_unlock(true, cx);
            s.touch_unlock(cx);
            assert!(s.busy.is_none(), "Touch ID not started");
        });
        assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unlock(..))));

        // A wrong password keeps the notice; the new one clears it, the edit is there.
        password_unlock(&state, "nope", cx);
        state.read_with(cx, |s, _| assert!(s.locked));
        assert!(notice(&state, cx).is_some(), "kept after a wrong password");
        password_unlock(&state, PW2, cx);
        state.read_with(cx, |s, _| {
            assert!(!s.locked);
            assert!(
                s.unlocked_vault()
                    .unwrap()
                    .items()
                    .any(|i| i.title == "Edited")
            );
        });
        assert!(notice(&state, cx).is_none(), "cleared by the unlock");
        // The enclave slot still opens the vault (same key): Touch ID works again.
        lock(&state, cx);
        state.read_with(cx, |s, _| assert_eq!(s.touch_policy(), Ok(())));
    }

    /// An edit the autosave has not written yet, so the next lock saves (and pre-merges).
    fn dirty_edit(state: &Entity<AppState>, cx: &mut TestAppContext) {
        state.update(cx, |s, _| {
            let id = s.unlocked_vault().unwrap().items().next().unwrap().id;
            s.vault
                .as_mut()
                .unwrap()
                .edit(|v| {
                    v.update(id, crate::text::now_millis(), |it| {
                        it.title = "Edited".into()
                    })
                })
                .unwrap()
                .unwrap();
        });
    }

    /// The entry recorded for `id`, with the tag it carries.
    fn mark_of(state: &Entity<AppState>, id: Uuid, cx: &mut TestAppContext) -> Option<LocalTag> {
        state.read_with(cx, |s, _| {
            s.settings.password_changed.get(&id).map(|m| m.tag.unwrap())
        })
    }

    /// Scan 2026-12-04 A: the quit's save pre-merges the other Mac's password change. The
    /// event it queues is handled before the process ends: recorded for this vault, and a
    /// relaunch asks for the password, no Touch ID.
    #[gpui::test]
    fn password_change_adopted_by_the_quit_save_is_recorded(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        enable(&state, cx);
        dirty_edit(&state, cx);
        other_mac_changes_password(&path);
        let (id, tag) = state.read_with(cx, |s, _| (s.vault_id.unwrap(), s.local_tag()));
        // The state writes settings.json here, as the app does to its support folder.
        let support = tempfile::tempdir().unwrap();
        let dir = support.path().to_owned();
        state.update(cx, |s, _| s.set_settings_dir_for_tests(dir));
        state.update(cx, |s, cx| s.quit(cx));
        assert_eq!(mark_of(&state, id, cx), tag, "recorded, this file's tag");
        // Only what quit wrote: a new state over the same folder.
        let on_disk = crate::persist::load_settings_from(support.path());
        assert_eq!(
            on_disk.password_changed.get(&id).and_then(|m| m.tag),
            tag,
            "written by quit"
        );
        let again = relaunch(
            crate::persist::load_settings_from(support.path()),
            &bio,
            &path,
            cx,
        );
        again.update(cx, |s, cx| {
            assert!(s.unlock_notice().is_some(), "notice after relaunch");
            assert!(s.touch_policy().is_err(), "no Touch ID after relaunch");
            s.auto_touch_unlock(false, cx);
            s.touch_unlock(cx);
            assert!(s.busy.is_none(), "no Touch ID prompt");
        });
        assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unlock(..))));
        password_unlock(&again, PW2, cx);
        again.read_with(cx, |s, _| assert!(!s.locked, "the new password opens it"));
    }

    /// Scan 2026-12-04 A: the same adoption inside the save of a vault switch is recorded
    /// for the vault being closed (its id and tag), not the one opened next.
    #[gpui::test]
    fn password_change_adopted_by_a_vault_switch_is_recorded_for_the_closed_vault(
        cx: &mut TestAppContext,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        enable(&state, cx);
        dirty_edit(&state, cx);
        other_mac_changes_password(&path);
        let (a, a_tag) = state.read_with(cx, |s, _| (s.vault_id.unwrap(), s.local_tag()));
        let other_dir = tempfile::tempdir().unwrap();
        let other_path = make_vault(other_dir.path());
        state.update(cx, |s, cx| s.open_vault(other_path.clone(), cx));
        cx.run_until_parked();
        password_unlock(&state, PW, cx);
        let (b, b_tag) = state.read_with(cx, |s, _| (s.vault_id.unwrap(), s.local_tag()));
        assert_ne!(a, b);
        assert_eq!(mark_of(&state, a, cx), a_tag, "the closed vault's entry");
        assert_ne!(a_tag, b_tag);
        assert_eq!(
            mark_of(&state, b, cx),
            None,
            "the other vault is unaffected"
        );
        state.read_with(cx, |s, _| assert!(s.unlock_notice().is_none() && !s.locked));
        // Back to the first vault: the requirement holds (and after a relaunch too).
        let settings = state.read_with(cx, |s, _| s.settings.clone());
        let again = relaunch(settings, &bio, &path, cx);
        again.read_with(cx, |s, _| {
            assert!(s.unlock_notice().is_some());
            assert!(s.touch_policy().is_err());
        });
    }

    /// While a task holds the vault the event waits in the queue; the lock comes as soon as
    /// the vault is back.
    #[gpui::test]
    fn password_changed_elsewhere_waits_for_a_task(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _bio, path) = setup(dir.path(), cx);
        state.update(cx, |s, _| s.busy = Some(Busy::ChangingPassword));
        other_mac_changes_password(&path);
        for _ in 0..20 {
            state.update(cx, |s, cx| s.tick(0.0, cx));
            std::thread::sleep(Duration::from_millis(25));
        }
        state.read_with(cx, |s, _| assert!(!s.locked, "held while busy"));
        state.update(cx, |s, _| s.busy = None);
        assert!(wait_for(&state, cx, |s| s.locked), "locked once back");
        assert!(notice(&state, cx).is_some());
    }

    /// Review 2026-12-04: the session locked (auto-lock, sleep, a task returning locked)
    /// before the queued event was handled: the requirement is recorded all the same, so
    /// the still-valid enclave slot cannot open the vault without the new password.
    #[gpui::test]
    fn password_changed_elsewhere_while_locked_still_requires_the_password(
        cx: &mut TestAppContext,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, _) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        state.update(cx, |s, cx| {
            assert_eq!(s.touch_policy(), Ok(()), "Touch ID offered before");
            s.handle_sync_event(SyncEvent::PasswordChangedElsewhere, cx);
            assert!(s.locked);
            assert!(s.unlock_notice().is_some(), "notice set");
            assert!(s.touch_policy().is_err(), "no Touch ID");
            let id = s.vault_id.unwrap();
            assert!(s.settings.password_changed.contains_key(&id), "persisted");
            s.auto_touch_unlock(true, cx);
            s.touch_unlock(cx);
            assert!(s.busy.is_none());
        });
        assert!(!bio.calls().iter().any(|c| matches!(c, Call::Unlock(..))));
    }

    /// A new state over this Mac's saved settings (a relaunch), the same fake Keychain.
    fn relaunch(
        settings: crate::state::Settings,
        bio: &Arc<FakeBiometrics>,
        path: &Path,
        cx: &mut TestAppContext,
    ) -> Entity<AppState> {
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        let (b, p) = (bio.clone(), path.to_owned());
        state.update(cx, |s, cx| {
            s.settings = settings;
            s.set_biometrics(b);
            s.open_vault(p, cx);
        });
        cx.run_until_parked();
        state
    }

    /// The requirement survives a relaunch (settings.json), only for its own vault, and only
    /// a master-password unlock of that vault clears it.
    #[gpui::test]
    fn password_requirement_survives_relaunch_and_is_per_vault(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, path) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        state.update(cx, |s, cx| {
            s.handle_sync_event(SyncEvent::PasswordChangedElsewhere, cx)
        });
        let support = tempfile::tempdir().unwrap();
        state.read_with(cx, |s, _| {
            crate::persist::save_settings_to(support.path(), &s.settings)
        });
        let saved = crate::persist::load_settings_from(support.path());
        let id = state.read_with(cx, |s, _| s.vault_id.unwrap());
        assert!(saved.password_changed.contains_key(&id));

        // Control: the same settings without the entry offer Touch ID after a relaunch.
        let mut without = saved.clone();
        without.password_changed.clear();
        let control = relaunch(without, &bio, &path, cx);
        control.read_with(cx, |s, _| {
            assert_eq!(s.touch_policy(), Ok(()));
            assert!(s.unlock_notice().is_none());
        });

        let again = relaunch(saved, &bio, &path, cx);
        again.update(cx, |s, cx| {
            assert!(s.unlock_notice().is_some(), "notice after relaunch");
            assert!(s.touch_policy().is_err(), "no Touch ID after relaunch");
            s.auto_touch_unlock(false, cx);
            s.touch_unlock(cx);
            assert!(s.busy.is_none(), "no Touch ID prompt");
        });
        // Another vault on the same Mac is not affected.
        let other_dir = tempfile::tempdir().unwrap();
        let other_path = make_vault(other_dir.path());
        let settings = again.read_with(cx, |s, _| s.settings.clone());
        let other = relaunch(settings, &bio, &other_path, cx);
        other.read_with(cx, |s, _| assert!(s.unlock_notice().is_none()));
        // Switching vaults does not clear it.
        again.update(cx, |s, cx| s.close_vault(cx));
        again.update(cx, |s, cx| s.open_vault(path.clone(), cx));
        cx.run_until_parked();
        assert!(notice(&again, cx).is_some(), "kept across a vault switch");
        // The password unlock clears it, in settings too.
        password_unlock(&again, PW, cx);
        again.read_with(cx, |s, _| {
            assert!(!s.locked);
            assert!(!s.settings.password_changed.contains_key(&id));
        });
        lock(&again, cx);
        assert!(notice(&again, cx).is_none());
    }

    /// Package 6: a file labelled with a previous format is never offered Touch ID (the
    /// policy wants the current format), and the older card holds Touch ID back like the
    /// newer one.
    #[gpui::test]
    fn older_version_gets_no_touch_id(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, bio, _) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        let unlock_calls = || {
            bio.calls()
                .iter()
                .filter(|c| matches!(c, Call::Unlock(..)))
                .count()
        };
        let before = unlock_calls();
        state.update(cx, |s, cx| {
            assert_eq!(s.touch_policy(), Ok(()));
            let current = s.touch.disk_format;
            s.touch.disk_format = Some(DiskFormat::Version(4));
            assert_eq!(s.touch_policy(), Err(TouchDenied::NotEnrolled));
            s.touch.disk_format = current;
            s.unlock_blocked = Some(crate::state::UnlockBlocked::OlderVersion);
            s.touch_unlock(cx);
            assert!(s.busy.is_none(), "manual Touch ID held back");
            s.touch.auto = TouchAuto::OnAppear;
            s.auto_touch_unlock(false, cx);
            assert!(s.busy.is_none(), "automatic Touch ID held back");
        });
        cx.run_until_parked();
        assert_eq!(unlock_calls(), before, "no Touch ID prompt");
    }

    /// After the switch, a Touch ID unlock refused for an older label blocks the card like
    /// the newer one: no error, failed attempt or stale mark.
    #[gpui::test]
    #[ignore = "reachable after MIN_FORMAT_VERSION = 5 (package 7)"]
    fn touch_unlock_older_version_blocks_the_card(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, _, _) = setup(dir.path(), cx);
        enable(&state, cx);
        lock(&state, cx);
        state.update(cx, |s, _| {
            s.touch_unlock_result(Ok(Err(SyncError::Vault(VaultError::UnsupportedVersion(4)))));
            assert_eq!(
                s.unlock_blocked,
                Some(crate::state::UnlockBlocked::OlderVersion)
            );
            assert!(s.error.is_none() && s.toast.is_none());
            let p = s.policy().unwrap();
            assert!(!p.stale);
            assert_eq!(p.failed_touch_attempts, 0);
        });
    }
}
