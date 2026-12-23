//! The app settings persisted in settings.json (specs/05-ui.md §2.5), read leniently so
//! that one malformed key or entry drops alone, and the `AppState` methods that apply and
//! write them.

use std::collections::BTreeMap;
use std::path::PathBuf;

use gpui::Context;
use serde::{Deserialize, Serialize};
use vault_core::{KdfParams, Uuid};
use vault_sync::Freshness;

use super::{
    AppState, PasswordChangedMark, Screen, StaleMark, Tagged, TouchIdPolicy, key_mismatch, local,
    prefs,
};
use crate::persist;

/// General and Sync & Backup settings (§2.5), persisted in `settings.json`. Missing keys
/// take defaults.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// `None` = never.
    pub auto_lock_minutes: Option<u32>,
    /// Lock on sleep, screen lock or fast user switch (one setting, 05 §2.5).
    pub lock_on_sleep: bool,
    pub clipboard_clear_secs: u32,
    /// Automatic snapshots on save (03 §4).
    pub backup_enabled: bool,
    /// Retention multiplier (03 §4), one of [`Settings::RETENTION_CHOICES`].
    pub retention_multiplier: f32,
    /// Touch ID policy per vault id (04 §2), tagged with the vault it belongs to (L-39,
    /// `local.rs`). No secrets. A malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub touch_id: BTreeMap<Uuid, Tagged<TouchIdPolicy>>,
    /// Light / dark override (05 §5). An unknown value falls back to the default alone.
    #[serde(deserialize_with = "lenient_scalar")]
    pub appearance: Appearance,
    /// Text size step (05 §6). An unknown value falls back to the default alone.
    #[serde(deserialize_with = "lenient_scalar")]
    pub text_size: TextSize,
    /// The first-run tips card was dismissed.
    pub onboarding_dismissed: bool,
    /// The main window's sidebar is collapsed (⌃⌘S). Per app, not per vault; the
    /// default (missing key) is expanded. An unknown value falls back to the default alone.
    #[serde(deserialize_with = "lenient_scalar")]
    pub sidebar_hidden: bool,
    /// Settings ▸ General ▸ "Show Vault in Dock" (05 §2.5, 04 §5b). Missing or
    /// unparsable = shown.
    #[serde(default = "shown", deserialize_with = "lenient_shown")]
    pub show_in_dock: bool,
    /// Argon2 costs each vault's header had at the last password unlock, create, password
    /// change or re-calibration on this Mac (security review 2026-11-26 L-01), tagged like
    /// `touch_id`. No secrets. A malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub kdf_seen: BTreeMap<Uuid, Tagged<KdfSeen>>,
    /// Newest item and slot stamps of each vault's file as this Mac last unlocked, merged or
    /// saved it (security review 2026-11-26 I-02), tagged like `touch_id`. Never lowered.
    /// No secrets. A malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub freshness_seen: BTreeMap<Uuid, Tagged<FreshnessSeen>>,
    /// Vaults whose file was below `freshness_seen` at an unlock and not yet accepted
    /// (security review 2026-11-28 L-37): the stale-file strip shows while the vault is
    /// unlocked. Cleared only by "Keep this version" or a restore on this Mac. No
    /// secrets. Tagged like `touch_id`; a list of ids from an older build reads as
    /// unclaimed entries. A malformed entry is dropped alone.
    #[serde(deserialize_with = "local::lenient_stale")]
    pub stale_vaults: BTreeMap<Uuid, Tagged<StaleMark>>,
    /// Vaults whose master password was changed on another Mac while this Mac held them
    /// (`SyncEvent::PasswordChangedElsewhere`, decision 2026-12-04): the next unlock must be
    /// by password (no Touch ID, the unlock card's notice), after a relaunch too. Cleared
    /// only by a master-password unlock of that vault. Before an unlock any entry of the id
    /// counts (entries are hints then, fail closed). No secrets. Tagged like `touch_id`; a
    /// malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub password_changed: BTreeMap<Uuid, Tagged<PasswordChangedMark>>,
    /// The unlock card's line after a lock while a key mismatch stood (format 5 package 6,
    /// review XA2): its kind only, so it outlives a quit. Shown for any entry of the id
    /// before an unlock; removed by the next successful unlock of that vault, whichever
    /// file it opens, so never judged for ownership. No secrets. Tagged like `touch_id`
    /// with the locked session; a malformed or unknown entry is dropped alone.
    #[serde(deserialize_with = "lenient_map")]
    pub lock_notices: BTreeMap<Uuid, Tagged<key_mismatch::LockNoticeMark>>,
    /// Folders of the last plaintext writes (CSV export, "Save decrypted copy…"), newest
    /// first, at most `plain_temps::MAX_DIRS`: swept for stale temps at launch and after
    /// each unlock (security review 2026-11-28 I-20). Folders only, never a file name. A
    /// malformed entry is dropped alone.
    #[serde(deserialize_with = "lenient_dirs")]
    pub plain_temp_dirs: Vec<PathBuf>,
}

/// The freshness anchor of one vault: the largest stamps and record count of a file version
/// this Mac authenticated or wrote (0 = none seen; a missing key reads as 0).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FreshnessSeen {
    pub max_item_modified_at: u64,
    pub slots_modified_at: u64,
    pub item_count: u64,
}

impl FreshnessSeen {
    pub(super) fn of(f: &Freshness) -> Self {
        Self {
            max_item_modified_at: f.max_item_modified_at.unwrap_or(0),
            slots_modified_at: f.slots_modified_at.unwrap_or(0),
            item_count: f.item_count as u64,
        }
    }

    /// Whether `peer` lacks a state this anchor has seen: either stamp is older (a missing
    /// stamp counts as 0, which is older only than a recorded one), or it holds fewer item
    /// records. Records never leave a file today: deletes keep a tombstone record, and
    /// core's `purge_tombstones_older_than` (which would drop them) is unused. If it is ever
    /// called, the count must stop counting here or every purge reads as a rollback.
    pub fn is_newer_than(&self, peer: &Freshness) -> bool {
        let peer = Self::of(peer);
        peer.max_item_modified_at < self.max_item_modified_at
            || peer.slots_modified_at < self.slots_modified_at
            || peer.item_count < self.item_count
    }

    /// Each stamp raised to `f`'s where that is newer, ignoring any stamp of `f` more than
    /// [`FRESHNESS_SKEW_MS`] ahead of `now_ms` (security review 2026-11-28 L-38): a forged
    /// or clock-skewed stamp must not make every authentic file read as stale.
    pub fn raised_within(self, f: &Freshness, now_ms: u64) -> Self {
        let f = Self::of(f).within(now_ms);
        Self {
            max_item_modified_at: self.max_item_modified_at.max(f.max_item_modified_at),
            slots_modified_at: self.slots_modified_at.max(f.slots_modified_at),
            item_count: self.item_count.max(f.item_count),
        }
    }

    /// This anchor with every stamp more than [`FRESHNESS_SKEW_MS`] ahead of `now_ms`
    /// forgotten (read as 0). Applied on read, so an anchor stored above the bound (an
    /// older build, an edited settings.json) heals: clamping it to the bound instead
    /// would stay ahead of every authentic file, since the bound moves with the clock.
    pub fn within(self, now_ms: u64) -> Self {
        let bound = now_ms.saturating_add(FRESHNESS_SKEW_MS);
        let keep = |stamp: u64| if stamp > bound { 0 } else { stamp };
        Self {
            max_item_modified_at: keep(self.max_item_modified_at),
            slots_modified_at: keep(self.slots_modified_at),
            item_count: self.item_count,
        }
    }
}

/// How far ahead of this Mac's clock a file's stamp may lie and still raise the freshness
/// anchor: one day, in milliseconds (L-38).
pub const FRESHNESS_SKEW_MS: u64 = 24 * 60 * 60 * 1000;

/// The Argon2 costs of a vault header as last seen on this Mac (no salt: a password change
/// draws a new one, and only the costs make a correct password slow or fail).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfSeen {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl From<&KdfParams> for KdfSeen {
    fn from(p: &KdfParams) -> Self {
        Self {
            m_cost_kib: p.m_cost_kib,
            t_cost: p.t_cost,
            p_cost: p.p_cost,
        }
    }
}

/// A per-vault map keeping every entry whose key is a UUID and whose value parses; the
/// others are dropped, and a value that is not a map at all is an empty map.
fn lenient_map<'de, D, T>(d: D) -> Result<BTreeMap<Uuid, T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    Ok(match Loose::deserialize(d)? {
        Loose::Map(map) => entries_of(map),
        _ => BTreeMap::new(),
    })
}

/// The entries of a per-vault map whose key is a UUID and whose value parses as `T`.
pub(super) fn entries_of<T: serde::de::DeserializeOwned>(
    map: serde_json::Map<String, serde_json::Value>,
) -> BTreeMap<Uuid, T> {
    map.into_iter()
        .filter_map(|(k, v)| Some((k.parse().ok()?, serde_json::from_value(v).ok()?)))
        .collect()
}

/// [`lenient_map`] for the list of folders to sweep: absolute paths only, de-duplicated,
/// at most `plain_temps::MAX_DIRS`.
fn lenient_dirs<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<PathBuf>, D::Error> {
    let Loose::List(dirs) = Loose::deserialize(d)? else {
        return Ok(Vec::new());
    };
    let mut out: Vec<PathBuf> = Vec::new();
    for dir in dirs
        .into_iter()
        .filter_map(Loose::into_str)
        .map(PathBuf::from)
    {
        if dir.is_absolute() && !out.contains(&dir) && out.len() < crate::plain_temps::MAX_DIRS {
            out.push(dir);
        }
    }
    Ok(out)
}

fn shown() -> bool {
    true
}

/// [`lenient_scalar`] for a bool whose default is `true`.
fn lenient_shown<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    Ok(match Loose::deserialize(d)? {
        Loose::Bool(b) => b,
        _ => true,
    })
}

/// Deserializes `T`, or its default if the value does not parse: one bad key in a
/// hand-edited settings.json must not reset every other setting. For fields inside a
/// per-vault entry, which is already a `serde_json::Value` ([`Loose::Map`]); top-level
/// settings use [`lenient_scalar`].
pub(super) fn lenient<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Default,
{
    let value = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(value).unwrap_or_default())
}

/// [`lenient`] for a top-level setting that is a bool or a unit enum spelled as a string,
/// without buffering the value: anything else is skipped and reads as the default.
fn lenient_scalar<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::de::DeserializeOwned + Default,
{
    use serde::de::IntoDeserializer;
    type E = serde::de::value::Error;
    let parsed = match Loose::deserialize(d)? {
        Loose::Bool(b) => T::deserialize(IntoDeserializer::<'_, E>::into_deserializer(b)),
        Loose::Str(s) => T::deserialize(IntoDeserializer::<'_, E>::into_deserializer(s.as_str())),
        _ => return Ok(T::default()),
    };
    Ok(parsed.unwrap_or_default())
}

/// One settings value read without buffering anything it does not need (APP-1, after
/// RUSTSEC-2026-0650): a bool or a string as such; a map of per-vault entries with each
/// entry's value kept alone as a `serde_json::Value`, so that one malformed entry drops
/// alone (the only `Value`s built from settings.json, each bounded by the file cap and
/// serde_json's nesting limit); a list one element at a time, each read like this but
/// never as a map (the lists hold strings); anything else skipped through `IgnoredAny`.
pub(super) enum Loose {
    Bool(bool),
    Str(String),
    Map(serde_json::Map<String, serde_json::Value>),
    List(Vec<Loose>),
    Other,
}

impl Loose {
    pub(super) fn into_str(self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s),
            _ => None,
        }
    }
}

impl<'de> Deserialize<'de> for Loose {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(LooseVisitor {
            list_element: false,
        })
    }
}

/// [`Loose`]'s visitor; `list_element` skips a map (nothing stored in a list is one).
struct LooseVisitor {
    list_element: bool,
}

/// A list element: [`Loose`] with any map or nested list skipped.
struct LooseElement(Loose);

impl<'de> Deserialize<'de> for LooseElement {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(LooseVisitor { list_element: true })
            .map(LooseElement)
    }
}

impl<'de> serde::de::Visitor<'de> for LooseVisitor {
    type Value = Loose;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, b: bool) -> Result<Loose, E> {
        Ok(Loose::Bool(b))
    }

    fn visit_str<E>(self, s: &str) -> Result<Loose, E> {
        Ok(Loose::Str(s.to_owned()))
    }

    fn visit_i64<E>(self, _: i64) -> Result<Loose, E> {
        Ok(Loose::Other)
    }

    fn visit_u64<E>(self, _: u64) -> Result<Loose, E> {
        Ok(Loose::Other)
    }

    fn visit_f64<E>(self, _: f64) -> Result<Loose, E> {
        Ok(Loose::Other)
    }

    fn visit_unit<E>(self) -> Result<Loose, E> {
        Ok(Loose::Other)
    }

    fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Loose, A::Error> {
        use serde::de::IgnoredAny;
        if self.list_element {
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            return Ok(Loose::Other);
        }
        let mut out = Vec::new();
        while let Some(LooseElement(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Loose::List(out))
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Loose, A::Error> {
        use serde::de::IgnoredAny;
        if self.list_element {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(Loose::Other);
        }
        // Inserted in order, a repeated key replacing the earlier value in place: the same
        // map a `serde_json::Value::Object` holds.
        let mut out = serde_json::Map::new();
        while let Some((k, v)) = map.next_entry::<String, serde_json::Value>()? {
            out.insert(k, v);
        }
        Ok(Loose::Map(out))
    }
}

/// Settings ▸ General ▸ Appearance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Appearance {
    #[default]
    System,
    Light,
    Dark,
}

impl Appearance {
    pub const ALL: [Self; 3] = [Self::System, Self::Light, Self::Dark];

    pub fn label(self) -> &'static str {
        match self {
            Self::System => "Follow system",
            Self::Light => "Light",
            Self::Dark => "Dark",
        }
    }
}

/// Settings ▸ General ▸ Text size: scales the base font, rem-based spacing and list rows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TextSize {
    #[default]
    Default,
    Large,
    Larger,
}

impl TextSize {
    pub const ALL: [Self; 3] = [Self::Default, Self::Large, Self::Larger];

    pub fn scale(self) -> f32 {
        match self {
            Self::Default => 1.0,
            Self::Large => 1.15,
            Self::Larger => 1.3,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Default",
            Self::Large => "Large",
            Self::Larger => "Larger",
        }
    }
}

impl Settings {
    /// Choices offered in the General tab.
    pub const AUTO_LOCK_CHOICES: [Option<u32>; 5] = [Some(1), Some(5), Some(15), Some(60), None];
    pub const CLIPBOARD_CHOICES: [u32; 4] = [15, 30, 60, 90];
    /// Segments offered in the Sync & Backup tab, within vault-sync's 0.5-4.0 range.
    pub const RETENTION_CHOICES: [f32; 4] = [0.5, 1.0, 2.0, 4.0];

    /// Replaces values outside the offered choices (hand-edited or corrupt settings.json)
    /// with the defaults, so `0` can never mean "lock immediately" or "clear at once".
    pub fn sanitized(mut self) -> Self {
        let defaults = Self::default();
        if !Self::AUTO_LOCK_CHOICES.contains(&self.auto_lock_minutes) {
            self.auto_lock_minutes = defaults.auto_lock_minutes;
        }
        if !Self::CLIPBOARD_CHOICES.contains(&self.clipboard_clear_secs) {
            self.clipboard_clear_secs = defaults.clipboard_clear_secs;
        }
        if !Self::RETENTION_CHOICES.contains(&self.retention_multiplier) {
            self.retention_multiplier = defaults.retention_multiplier;
        }
        self
    }
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: Some(5),
            lock_on_sleep: true,
            clipboard_clear_secs: 30,
            backup_enabled: true,
            retention_multiplier: vault_sync::RETENTION_MULTIPLIER_DEFAULT,
            touch_id: BTreeMap::new(),
            appearance: Appearance::System,
            text_size: TextSize::Default,
            onboarding_dismissed: false,
            sidebar_hidden: false,
            show_in_dock: true,
            kdf_seen: BTreeMap::new(),
            freshness_seen: BTreeMap::new(),
            stale_vaults: BTreeMap::new(),
            password_changed: BTreeMap::new(),
            lock_notices: BTreeMap::new(),
            plain_temp_dirs: Vec::new(),
        }
    }
}

impl AppState {
    /// Starts with persisted settings (`main`); tests keep the defaults.
    pub fn with_settings(mut self, settings: Settings) -> Self {
        self.settings = settings;
        self
    }

    /// Writes settings.json (not in tests, unless one set [`Self::settings_dir`]).
    pub(crate) fn write_settings(&self) {
        if let Some(dir) = &self.settings_dir {
            persist::save_settings_to(dir, &self.settings);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_settings_dir_for_tests(&mut self, dir: PathBuf) {
        self.settings_dir = Some(dir);
    }

    /// `reset`: settings.json was unreadable and reset (`persist::load_settings_checked`).
    pub fn with_settings_reset(mut self, reset: bool) -> Self {
        self.settings_reset_notice = reset;
        self
    }

    /// Settings sheet edits: applied live (auto-lock and clipboard read `self.settings`
    /// each time) and written to settings.json.
    pub fn update_settings(&mut self, cx: &mut Context<Self>, f: impl FnOnce(&mut Settings)) {
        let before = self.settings.clone();
        f(&mut self.settings);
        self.settings = self.settings.clone().sanitized();
        if self.settings != before {
            self.apply_backup_settings();
            if (self.settings.appearance, self.settings.text_size)
                != (before.appearance, before.text_size)
            {
                crate::theme::set_prefs(&self.settings, cx);
                crate::theme::reapply(cx);
            }
            // `persist_recent` is off in tests: they never touch the activation policy.
            if self.persist_recent && self.settings.show_in_dock != before.show_in_dock {
                prefs::apply_dock_icon(self.settings.show_in_dock, cx);
            }
            self.write_settings();
            cx.notify();
        }
    }

    /// The settings-reset notice (scan 2026-12-04 C) once the vault is unlocked and the toast
    /// slot is free: after the unlock's own toasts (WEAK_KDF, a held
    /// result, a danger toast) had their time, never in place of one. Pending until shown;
    /// the tick retries.
    pub(super) fn show_settings_reset_if_free(&mut self, cx: &mut Context<Self>) {
        if !self.settings_reset_notice
            || self.locked
            || self.screen != Screen::Main
            || self.toast.is_some()
            || self.protect_toast
        {
            return;
        }
        self.show_toast(SETTINGS_RESET, cx);
        if self
            .toast
            .as_ref()
            .is_some_and(|t| t.message == SETTINGS_RESET)
        {
            self.settings_reset_notice = false;
        }
    }
}

/// The first unlock after an unreadable settings.json was reset (scan 2026-12-04 C).
pub const SETTINGS_RESET: &str = "This Mac's saved settings could not be read and were reset. \
    Touch ID and the check for an older vault file start fresh.";
