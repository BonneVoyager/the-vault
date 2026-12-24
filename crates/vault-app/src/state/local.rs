//! Ownership of this Mac's per-vault local state (security review 2026-11-28 L-39).
//!
//! Every per-vault entry in `settings.json` (`touch_id`, `kdf_seen`, `freshness_seen`,
//! `stale_vaults`) is a [`Tagged`] value: besides its content it carries the hex of the
//! `local_state_tag` of the vault it belongs to (01 §3; a value only a holder of the vault
//! key can compute) and that vault's key epoch. The plaintext vault
//! id finds an entry; only the tag says whose it is.
//!
//! - Before an unlock the tag cannot be computed: entries are hints only (whether to offer
//!   Touch ID, the "encryption settings changed" text), and the only write is the failed
//!   Touch ID attempt counter.
//! - After every successful unlock [`AppState::claim_local`] judges each entry of the
//!   vault's id once ([`claim`]): the unlocked vault's own tag, or no tag yet (an entry from
//!   an older build: adopted), makes it this vault's; another tag makes it another file's,
//!   which this session neither reads nor changes, and the main window shows the
//!   foreign-vault strip ([`AppState::foreign_strip`]). An entry carrying another tag
//!   becomes this vault's only by: a password unlock in the same open session that last
//!   held that tag (the key changed under this session: a rotation on another device,
//!   adopted here), a key rotation this Mac performed ([`AppState::rekey_local`]), or the
//!   user's "Use this vault on this Mac" ([`AppState::use_this_vault`]).
//!
//! The tag is not a key but sensitive metadata: it is never logged, shown or put into
//! diagnostics; its `Debug` output is redacted.

use std::collections::BTreeMap;

use gpui::Context;
use serde::{Deserialize, Serialize};
use vault_core::{SecretString, Uuid};
use vault_sync::SyncedVault;

use super::security::{Failure, kdf_seen_of};
use super::{AppState, Busy, SECURITY_TAB, SecurityForm};

/// The foreign-vault strip (L-39, owner decision 2026-11-30), ordinary wording.
pub const FOREIGN_STRIP: &str = "This Mac's saved settings are for a different version of this \
     vault. If you replaced the vault key on another device, choose Use this vault on this Mac.";
/// The foreign-vault strip when the open file's key epoch is below the stored one (owner
/// wording 2026-11-30: the stored epoch may come from a re-claim or a claimed file).
pub const FOREIGN_ROLLBACK: &str = "This vault file is from before the newest vault key this \
     Mac has seen for it. It may be an old copy.";
/// The strip's second link, and the Security tab row and button that run it.
pub const USE_THIS_VAULT: &str = "Use this vault on this Mac";
/// The danger confirm, always shown in front of the password prompt (owner decision
/// 2026-11-30: an impostor chooses its own key epoch, so the epoch cannot pick a friendlier
/// path). The Touch ID sentence is always there: the action always removes this vault id's
/// Keychain item, whether or not this Mac still lists a setup for it.
pub const USE_FILE_CONFIRM: &str = "Use this file as the vault this Mac remembers? It may be \
     your vault after its key was replaced on another device, an older copy of it, or a \
     different file with the same identity. Touch ID will need to be enabled again.";
/// Put in front of [`USE_FILE_CONFIRM`] when the open file's key epoch is below a stored one.
pub const USE_FILE_CONFIRM_OLDER: &str = "This Mac has seen a newer vault key for this vault.";
/// Its confirming button.
pub const USE_OLD_FILE: &str = "Use this file";
/// The prompt's line above the password field.
pub const USE_THIS_VAULT_PROMPT: &str = "Enter your master password to use this vault on this Mac.";
/// Toast after the action; [`TOUCH_ID_AGAIN`] follows when a Touch ID setup was removed.
pub const USED_THIS_VAULT: &str = "This Mac now uses this vault.";
pub const TOUCH_ID_AGAIN: &str = "Touch ID needs to be enabled again.";
/// Status text of "Use Touch ID" in a foreign session.
pub const TOUCH_ID_FOREIGN: &str = "This Mac's saved settings are for a different version of \
     this vault. Choose Use this vault on this Mac first.";

/// `UnlockedVault::local_state_tag` of a vault. Stored as 64 hex digits; `Debug` is redacted.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LocalTag(pub(crate) [u8; 32]);

impl std::fmt::Debug for LocalTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalTag(..)")
    }
}

impl Serialize for LocalTag {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(64);
        for b in self.0 {
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0xf)] as char);
        }
        s.serialize_str(&out)
    }
}

impl<'de> Deserialize<'de> for LocalTag {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        let bad = || serde::de::Error::custom("a tag is 64 hex digits");
        let digits = text.as_bytes();
        if digits.len() != 64 {
            return Err(bad());
        }
        let mut tag = [0u8; 32];
        for (i, byte) in tag.iter_mut().enumerate() {
            let hi = char::from(digits[2 * i]).to_digit(16).ok_or_else(bad)?;
            let lo = char::from(digits[2 * i + 1]).to_digit(16).ok_or_else(bad)?;
            *byte = (hi << 4 | lo) as u8;
        }
        Ok(Self(tag))
    }
}

/// A per-vault entry of `settings.json` and the vault it belongs to: the tag and key epoch
/// (`key_epoch`, not secret) of that vault. Both absent: written by a build from before
/// L-39, not yet claimed. A malformed tag or epoch, or one without the other, drops the
/// entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(
    try_from = "RawTagged<T>",
    bound(deserialize = "T: serde::de::DeserializeOwned")
)]
pub struct Tagged<T> {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tag: Option<LocalTag>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub epoch: Option<u64>,
    #[serde(flatten)]
    pub value: T,
}

/// [`Tagged`] as read, before the tag and epoch are checked to come together.
#[derive(Deserialize)]
struct RawTagged<T> {
    #[serde(default)]
    tag: Option<LocalTag>,
    #[serde(default)]
    epoch: Option<u64>,
    #[serde(flatten)]
    value: T,
}

impl<T> TryFrom<RawTagged<T>> for Tagged<T> {
    type Error = &'static str;
    fn try_from(raw: RawTagged<T>) -> Result<Self, Self::Error> {
        if raw.tag.is_some() != raw.epoch.is_some() {
            return Err("a tag and its key epoch come together");
        }
        Ok(Self {
            tag: raw.tag,
            epoch: raw.epoch,
            value: raw.value,
        })
    }
}

impl<T> Tagged<T> {
    /// An entry written by this Mac for the vault `owner`.
    pub fn new(owner: LocalSession, value: T) -> Self {
        Self {
            tag: Some(owner.tag),
            epoch: Some(owner.epoch),
            value,
        }
    }

    /// An entry as a build from before L-39 wrote it.
    pub fn unclaimed(value: T) -> Self {
        Self {
            tag: None,
            epoch: None,
            value,
        }
    }

    fn set_owner(&mut self, owner: LocalSession) -> bool {
        let changed = self.tag != Some(owner.tag) || self.epoch != Some(owner.epoch);
        self.tag = Some(owner.tag);
        self.epoch = Some(owner.epoch);
        changed
    }
}

impl<T> std::ops::Deref for Tagged<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> std::ops::DerefMut for Tagged<T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.value
    }
}

/// Content of a `stale_vaults` entry: the flag is the entry itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StaleMark {}

/// Content of a `password_changed` entry: the flag is the entry itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PasswordChangedMark {}

/// The tag and key epoch of the vault an unlock opened (also the owner stored in an entry).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalSession {
    pub tag: LocalTag,
    pub epoch: u64,
}

/// The session of `vault` if it is unlocked.
pub(super) fn local_of(vault: &SyncedVault) -> Option<LocalSession> {
    vault.vault().map(|v| LocalSession {
        tag: LocalTag(v.local_state_tag()),
        epoch: v.key_epoch(),
    })
}

/// What an unlock may do with one stored entry of its vault id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The entry carries the unlocked vault's tag.
    Mine,
    /// No tag yet (an older build wrote it): the first unlock takes it over as it is.
    Adopt,
    /// Another tag, which this same open session held at an earlier unlock, and this is a
    /// password unlock of a strictly later key epoch: the key changed under this session.
    Reclaim,
    /// Another file's entry: not read, not written, not acted on, until the user chooses
    /// "Use this vault on this Mac".
    Foreign,
}

impl Claim {
    /// The entry is (now) the unlocked vault's, content included.
    pub fn owns(self) -> bool {
        !matches!(self, Self::Foreign)
    }
}

/// Judges an entry tagged `entry` for the vault just unlocked (`mine`). `prev`: the session
/// this open vault had at its previous unlock, if any; `password`: a master-password unlock.
pub fn claim(
    entry: Option<LocalTag>,
    mine: LocalSession,
    prev: Option<LocalSession>,
    password: bool,
) -> Claim {
    match entry {
        None => Claim::Adopt,
        Some(t) if t == mine.tag => Claim::Mine,
        // Strictly later (security review 2026-12-04 I-30): a key replacement always adds
        // 1 to the epoch, so another key at the same epoch is another file.
        Some(t) if password && prev.is_some_and(|p| p.tag == t && mine.epoch > p.epoch) => {
            Claim::Reclaim
        }
        Some(_) => Claim::Foreign,
    }
}

/// `map[id]` if it carries `tag`.
pub(super) fn owned<T>(
    map: &BTreeMap<Uuid, Tagged<T>>,
    id: Uuid,
    tag: Option<LocalTag>,
) -> Option<&T> {
    map.get(&id)
        .filter(|e| tag.is_some() && e.tag == tag)
        .map(|e| &e.value)
}

/// [`owned`], mutable.
pub(super) fn owned_mut<T>(
    map: &mut BTreeMap<Uuid, Tagged<T>>,
    id: Uuid,
    tag: Option<LocalTag>,
) -> Option<&mut T> {
    map.get_mut(&id)
        .filter(|e| tag.is_some() && e.tag == tag)
        .map(|e| &mut e.value)
}

/// Whether `map` holds an entry for `id` that is not `tag`'s (another file's).
fn foreign_in<T>(map: &BTreeMap<Uuid, Tagged<T>>, id: Uuid, tag: Option<LocalTag>) -> bool {
    map.get(&id).is_some_and(|e| tag.is_none() || e.tag != tag)
}

/// The key epoch stored in `map[id]` if that entry is not `tag`'s.
fn foreign_epoch<T>(map: &BTreeMap<Uuid, Tagged<T>>, id: Uuid, tag: LocalTag) -> Option<u64> {
    map.get(&id)
        .filter(|e| e.tag != Some(tag))
        .and_then(|e| e.epoch)
}

/// Writes `value` as `id`'s entry for the vault `owner`, unless the entry is another
/// file's. Returns whether it wrote.
pub(super) fn put<T>(
    map: &mut BTreeMap<Uuid, Tagged<T>>,
    id: Uuid,
    owner: LocalSession,
    value: T,
) -> bool {
    if foreign_in(map, id, Some(owner.tag)) {
        return false;
    }
    map.insert(id, Tagged::new(owner, value));
    true
}

/// Removes `id`'s entry if it carries `tag`. Returns whether it removed one.
pub(super) fn remove_owned<T>(
    map: &mut BTreeMap<Uuid, Tagged<T>>,
    id: Uuid,
    tag: Option<LocalTag>,
) -> bool {
    if owned(map, id, tag).is_none() {
        return false;
    }
    map.remove(&id);
    true
}

/// Applies [`claim`] to `map[id]`. Returns whether the map changed.
fn claim_in<T>(
    map: &mut BTreeMap<Uuid, Tagged<T>>,
    id: Uuid,
    mine: LocalSession,
    prev: Option<LocalSession>,
    password: bool,
) -> bool {
    match map.get_mut(&id) {
        Some(entry) if claim(entry.tag, mine, prev, password).owns() => entry.set_owner(mine),
        _ => false,
    }
}

/// Re-tags `map[id]` from `old` to `new` (a rotation on this Mac). Returns whether it did.
fn retag_in<T>(
    map: &mut BTreeMap<Uuid, Tagged<T>>,
    id: Uuid,
    old: LocalTag,
    new: LocalSession,
) -> bool {
    match map.get_mut(&id) {
        Some(e) if e.tag == Some(old) => e.set_owner(new),
        _ => false,
    }
}

/// `stale_vaults`: a map of tagged entries; a list of ids (written before L-39) reads as
/// unclaimed entries. A malformed entry is dropped alone; any other value is empty.
pub(super) fn lenient_stale<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<Uuid, Tagged<StaleMark>>, D::Error> {
    Ok(match super::settings::Loose::deserialize(d)? {
        super::settings::Loose::List(ids) => ids
            .into_iter()
            .filter_map(|v| v.into_str()?.parse().ok())
            .map(|id| (id, Tagged::unclaimed(StaleMark {})))
            .collect(),
        super::settings::Loose::Map(map) => super::settings::entries_of(map),
        _ => BTreeMap::new(),
    })
}

/// The foreign-vault strip (L-39): the unlocked vault is not the one this Mac's entries for
/// its id belong to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForeignStrip {
    /// The open file's key epoch is below one stored in those entries: it is from before a
    /// key replacement this Mac has seen.
    pub rollback: bool,
}

impl ForeignStrip {
    pub fn message(self) -> &'static str {
        if self.rollback {
            FOREIGN_ROLLBACK
        } else {
            FOREIGN_STRIP
        }
    }
}

impl AppState {
    /// The tag of the vault the current session unlocked, if any.
    pub(crate) fn local_tag(&self) -> Option<LocalTag> {
        self.local.map(|l| l.tag)
    }

    /// The tag and key epoch of the vault the current session unlocked, if any.
    #[cfg(test)]
    pub(crate) fn local_session(&self) -> Option<LocalSession> {
        self.local
    }

    /// The owner new entries of this session are written for: `None` (write nothing) while
    /// some stored entry of this vault id is another file's. Such a session runs with
    /// empty local state: creating an entry in a store the other file has none in yet would
    /// leave that file with a foreign entry of its own.
    pub(super) fn write_owner(&self) -> Option<LocalSession> {
        self.local.filter(|_| !self.local_foreign())
    }

    /// After every successful unlock (password, Touch ID, create, the re-entered password,
    /// restore) and after a security operation that re-checked the password: judges each
    /// stored entry of this vault id against `session` (see [`claim`]), records `session`
    /// as this open vault's, and points the local backups root at the owner's folder only if
    /// no entry is another file's. `password`: a master-password unlock (may re-claim).
    /// Writes settings.json only when an entry changed owner.
    pub(super) fn claim_local(&mut self, session: Option<LocalSession>, password: bool) {
        let (Some(id), Some(mine)) = (self.vault_id, session) else {
            return;
        };
        let prev = self.local;
        let s = &mut self.settings;
        let mut changed = claim_in(&mut s.touch_id, id, mine, prev, password);
        changed |= claim_in(&mut s.kdf_seen, id, mine, prev, password);
        changed |= claim_in(&mut s.freshness_seen, id, mine, prev, password);
        changed |= claim_in(&mut s.stale_vaults, id, mine, prev, password);
        changed |= claim_in(&mut s.password_changed, id, mine, prev, password);
        self.local = Some(mine);
        if changed {
            self.save_policy();
        }
        self.apply_backups_root();
    }

    /// This Mac replaced the vault key of the open vault (`rotation.rs`): its entries move
    /// from the old tag to the new one, with the new epoch, in the same step.
    pub(super) fn rekey_local(
        &mut self,
        id: Uuid,
        old: Option<LocalTag>,
        new: Option<LocalSession>,
    ) {
        let Some(new) = new else {
            return;
        };
        if let Some(old) = old {
            self.rekey_entries(id, old, new);
        }
        if self.vault_id == Some(id) {
            self.local = Some(new);
            self.apply_backups_root();
        }
    }

    /// [`Self::rekey_local`]'s settings half: `id`'s entries tagged `old` move to `new`, and
    /// nothing else (also for a vault no longer open, `key_mismatch.rs`).
    pub(super) fn rekey_entries(&mut self, id: Uuid, old: LocalTag, new: LocalSession) {
        let s = &mut self.settings;
        let mut changed = retag_in(&mut s.touch_id, id, old, new);
        changed |= retag_in(&mut s.kdf_seen, id, old, new);
        changed |= retag_in(&mut s.freshness_seen, id, old, new);
        changed |= retag_in(&mut s.stale_vaults, id, old, new);
        changed |= retag_in(&mut s.password_changed, id, old, new);
        if changed {
            self.save_policy();
        }
    }

    /// Whether [`Self::claim_local`] would leave some entry of `id` another file's for a
    /// vault unlocked as `mine` (a password unlock), `prev` being the session it held before.
    /// Judges without writing: for a vault that is no longer the open one.
    pub(super) fn judged_foreign(
        &self,
        id: Uuid,
        mine: LocalSession,
        prev: Option<LocalSession>,
    ) -> bool {
        fn foreign<T>(
            map: &BTreeMap<Uuid, Tagged<T>>,
            id: Uuid,
            mine: LocalSession,
            prev: Option<LocalSession>,
        ) -> bool {
            map.get(&id)
                .is_some_and(|e| !claim(e.tag, mine, prev, true).owns())
        }
        let s = &self.settings;
        foreign(&s.touch_id, id, mine, prev)
            || foreign(&s.kdf_seen, id, mine, prev)
            || foreign(&s.freshness_seen, id, mine, prev)
            || foreign(&s.stale_vaults, id, mine, prev)
            || foreign(&s.password_changed, id, mine, prev)
    }

    /// Some stored entry of the open vault's id is another file's.
    pub(super) fn local_foreign(&self) -> bool {
        let Some(id) = self.vault_id else {
            return false;
        };
        self.foreign_for(id, self.local_tag())
    }

    /// [`Self::local_foreign`] for vault `id` unlocked with `tag` (also a vault no longer
    /// open: an attachment task's, returned after a switch).
    pub(super) fn foreign_for(&self, id: Uuid, tag: Option<LocalTag>) -> bool {
        let s = &self.settings;
        foreign_in(&s.touch_id, id, tag)
            || foreign_in(&s.kdf_seen, id, tag)
            || foreign_in(&s.freshness_seen, id, tag)
            || foreign_in(&s.stale_vaults, id, tag)
            || foreign_in(&s.password_changed, id, tag)
    }

    /// The Touch ID setup stored for this vault id is another file's.
    pub fn touch_foreign(&self) -> bool {
        self.vault_id
            .is_some_and(|id| foreign_in(&self.settings.touch_id, id, self.local_tag()))
    }

    /// The foreign-vault strip of the main window, derived from the session on every call:
    /// only while a vault is unlocked and some entry of its id is another file's. Writes
    /// nothing.
    pub fn foreign_strip(&self) -> Option<ForeignStrip> {
        let (Some(id), Some(mine)) = (self.vault_id, self.local) else {
            return None;
        };
        if self.locked || self.unlocked_vault().is_none() || !self.local_foreign() {
            return None;
        }
        let s = &self.settings;
        let stored = [
            foreign_epoch(&s.touch_id, id, mine.tag),
            foreign_epoch(&s.kdf_seen, id, mine.tag),
            foreign_epoch(&s.freshness_seen, id, mine.tag),
            foreign_epoch(&s.stale_vaults, id, mine.tag),
            foreign_epoch(&s.password_changed, id, mine.tag),
        ]
        .into_iter()
        .flatten()
        .max();
        Some(ForeignStrip {
            rollback: stored.is_some_and(|e| mine.epoch < e),
        })
    }

    /// "Use this vault on this Mac" on the foreign-vault strip (or the Security tab's row):
    /// Settings ▸ Security with the danger confirm ([`Self::use_confirm_message`]), always,
    /// then the master-password prompt.
    pub fn request_use_this_vault(&mut self, cx: &mut Context<Self>) {
        if self.foreign_strip().is_none() || self.busy.is_some() {
            return;
        }
        self.settings_tab = SECURITY_TAB;
        self.open_settings(true, cx);
        self.set_security_form(Some(SecurityForm::UseThisVault), cx);
        self.security.use_confirmed = false;
        self.arm_confirm(cx);
        cx.notify();
    }

    /// The confirm's text: [`USE_FILE_CONFIRM`], after [`USE_FILE_CONFIRM_OLDER`] when the
    /// open file's key epoch is below one stored in this Mac's entries for its id.
    pub fn use_confirm_message(&self) -> String {
        match self.foreign_strip() {
            Some(f) if f.rollback => format!("{USE_FILE_CONFIRM_OLDER} {USE_FILE_CONFIRM}"),
            _ => USE_FILE_CONFIRM.to_owned(),
        }
    }

    /// "Use this file" in the confirm (after its guard): the password prompt comes next.
    pub fn confirm_use_old_file(&mut self, cx: &mut Context<Self>) {
        if self.security.form != Some(SecurityForm::UseThisVault) || !self.confirm_settled(cx) {
            return;
        }
        self.security.use_confirmed = true;
        cx.notify();
    }

    /// The master password for "Use this vault on this Mac": checked against the open
    /// vault on a background thread (a wrong password changes nothing); then, on the main
    /// thread in one step, this vault id's Touch ID setup is removed (entry, Keychain item,
    /// enclave key: they belong to the other file) and every per-vault entry is written
    /// fresh for this vault ([`Self::adopt_local_state`]). A lock while the check runs still
    /// finishes the step (the password was right); a vault close drops the result before
    /// anything is removed or written, so the strip shows again and the action can repeat.
    pub fn use_this_vault(&mut self, password: SecretString, cx: &mut Context<Self>) {
        if self.foreign_strip().is_none()
            || self.security.form != Some(SecurityForm::UseThisVault)
            || !self.security.use_confirmed
        {
            return;
        }
        let Some(id) = self.vault_id else {
            return;
        };
        self.security_task(
            Busy::UsingThisVault,
            cx,
            move |vault| vault.unlock(&password).map_err(Failure::refused),
            move |this| this.adopt_local_state(id),
        );
    }

    /// Every per-vault entry of `id` written fresh for the vault this session holds (the
    /// owner's choice, L-39): no Touch ID entry (removed with its Keychain item), `kdf_seen`
    /// from the current header, the anchor from the current file, no stale flag; the Touch
    /// ID clock as after a password unlock. Both Unsaved folders stay as they are. Returns
    /// the toast.
    fn adopt_local_state(&mut self, id: Uuid) -> String {
        let had_touch = self.settings.touch_id.contains_key(&id);
        if self.vault_id == Some(id) && self.local.is_some() {
            if let Err(e) = self.biometrics.unenroll(id) {
                eprintln!("vault: could not remove the Touch ID Keychain item: {e}");
            }
            let s = &mut self.settings;
            s.touch_id.remove(&id);
            s.kdf_seen.remove(&id);
            s.freshness_seen.remove(&id);
            s.stale_vaults.remove(&id);
            s.password_changed.remove(&id);
            if let (Some(owner), Some(seen)) =
                (self.local, self.vault.as_ref().and_then(kdf_seen_of))
            {
                put(&mut self.settings.kdf_seen, id, owner, seen);
            }
            self.save_policy();
            self.raise_freshness();
            self.apply_backups_root();
            self.touch.enrolled = false;
            self.touch.suspect = false;
            self.touch.biometry_changed = false;
            if !self.locked {
                self.unlocked_with_password_at = Some(std::time::Instant::now());
            }
        }
        self.security.use_confirmed = false;
        if had_touch {
            format!("{USED_THIS_VAULT} {TOUCH_ID_AGAIN}")
        } else {
            USED_THIS_VAULT.to_owned()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(b: u8, epoch: u64) -> LocalSession {
        LocalSession {
            tag: LocalTag([b; 32]),
            epoch,
        }
    }

    #[test]
    fn tag_is_hex_and_debug_is_redacted() {
        let tag = LocalTag([0xab; 32]);
        let json = serde_json::to_string(&tag).unwrap();
        assert_eq!(json, format!("\"{}\"", "ab".repeat(32)));
        assert_eq!(serde_json::from_str::<LocalTag>(&json).unwrap(), tag);
        assert_eq!(
            serde_json::from_str::<LocalTag>(&format!("\"{}\"", "AB".repeat(32))).unwrap(),
            tag
        );
        for bad in ["\"ab\"", &format!("\"{}\"", "zz".repeat(32)), "7", "null"] {
            assert!(serde_json::from_str::<LocalTag>(bad).is_err(), "{bad}");
        }
        assert_eq!(format!("{tag:?}"), "LocalTag(..)");
        let entry = Tagged::new(session(0xab, 2), StaleMark {});
        assert!(!format!("{entry:?}").contains("ab"), "{entry:?}");
    }

    /// The tag and the epoch come together or not at all; either malformed drops the entry.
    #[test]
    fn tag_and_epoch_parse_together() {
        let tag = "cd".repeat(32);
        let parse = |json: &str| serde_json::from_str::<Tagged<StaleMark>>(json);
        let ok = parse(&format!(r#"{{"tag": "{tag}", "epoch": 3}}"#)).unwrap();
        assert_eq!((ok.tag, ok.epoch), (Some(LocalTag([0xcd; 32])), Some(3)));
        assert_eq!(parse("{}").unwrap(), Tagged::unclaimed(StaleMark {}));
        for bad in [
            format!(r#"{{"tag": "{tag}"}}"#),
            r#"{"epoch": 3}"#.to_owned(),
            format!(r#"{{"tag": "{tag}", "epoch": -1}}"#),
            format!(r#"{{"tag": "{tag}", "epoch": "3"}}"#),
            format!(r#"{{"tag": "{tag}", "epoch": 1.5}}"#),
            format!(r#"{{"tag": "{tag}", "epoch": 18446744073709551616}}"#),
            r#"{"tag": "xyz", "epoch": 3}"#.to_owned(),
        ] {
            assert!(parse(&bad).is_err(), "{bad}");
        }
        let json = serde_json::to_string(&ok).unwrap();
        assert_eq!(json, format!(r#"{{"tag":"{tag}","epoch":3}}"#));
    }

    #[test]
    fn claim_rules() {
        let (a, b) = (session(1, 3), session(2, 3));
        assert_eq!(claim(None, a, None, false), Claim::Adopt);
        assert_eq!(claim(Some(a.tag), a, None, false), Claim::Mine);
        assert_eq!(claim(Some(b.tag), a, None, true), Claim::Foreign);
        // Same id, greater epoch alone never re-claims.
        let later = session(1, 9);
        assert_eq!(claim(Some(b.tag), later, None, true), Claim::Foreign);
        // In-session, password, strictly later epoch: re-claims; not by Touch ID, not at
        // an equal epoch (I-30), not lower.
        assert_eq!(claim(Some(b.tag), a, Some(b), true), Claim::Foreign);
        assert_eq!(claim(Some(b.tag), later, Some(b), true), Claim::Reclaim);
        assert_eq!(
            claim(Some(b.tag), session(1, 4), Some(b), true),
            Claim::Reclaim
        );
        // A vault below format 4 (epoch 0) rotated here or elsewhere reaches epoch 1.
        assert_eq!(
            claim(Some(b.tag), session(1, 1), Some(session(2, 0)), true),
            Claim::Reclaim
        );
        assert_eq!(
            claim(Some(b.tag), session(1, 0), Some(session(2, 0)), true),
            Claim::Foreign
        );
        assert_eq!(claim(Some(b.tag), later, Some(b), false), Claim::Foreign);
        assert_eq!(
            claim(Some(b.tag), session(1, 2), Some(b), true),
            Claim::Foreign
        );
        // The previous session was another tag than the entry's.
        assert_eq!(
            claim(Some(b.tag), a, Some(session(7, 0)), true),
            Claim::Foreign
        );
    }

    #[test]
    fn put_and_owned_respect_the_tag() {
        let (a, b) = (session(1, 0), session(2, 0));
        let id = Uuid::new_v4();
        let mut map: BTreeMap<Uuid, Tagged<StaleMark>> = BTreeMap::new();
        assert!(put(&mut map, id, a, StaleMark {}));
        assert_eq!(map[&id].epoch, Some(0));
        assert!(owned(&map, id, Some(a.tag)).is_some());
        assert!(owned(&map, id, Some(b.tag)).is_none());
        assert!(owned(&map, id, None).is_none());
        assert!(
            !put(&mut map, id, b, StaleMark {}),
            "another file's entry is not overwritten"
        );
        assert!(!remove_owned(&mut map, id, Some(b.tag)));
        assert_eq!(map[&id].tag, Some(a.tag));
        map.insert(id, Tagged::unclaimed(StaleMark {}));
        assert!(
            owned(&map, id, Some(a.tag)).is_none(),
            "unclaimed is not read before a claim"
        );
        assert!(!put(&mut map, id, a, StaleMark {}), "nor written");
        assert!(!remove_owned(&mut map, id, None));
    }
}
