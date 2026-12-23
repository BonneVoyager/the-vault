//! The stale-file strip and this Mac's freshness anchor (I-02, L-37, L-38, L-39): a vault
//! file older than the version last seen here is flagged; the anchor is raised after each
//! unlock, save or merge, and reset by "Keep this version" and by a restore.

use gpui::Context;
use vault_sync::{Freshness, SyncedVault};

use super::local::{self, LocalSession};
use super::sync::SYNC_TAB;
use super::{AppState, FreshnessSeen};
use crate::text;

/// A rolled-back vault file, as detected (I-02).
#[derive(Debug, Clone, Copy)]
pub struct StaleFile {
    /// The file's stamps.
    pub peer: Freshness,
}

/// The stale-file strip's text, while the vault's `stale_vaults` flag is set (I-02, L-37).
pub const STALE_STRIP: &str = "This vault file is older than the version last seen on this Mac.";
/// Toast when "Keep this version" cannot accept the file now (L-37).
pub const KEEP_NOT_YET: &str = "Could not accept this version yet. Try again in a moment.";

impl AppState {
    /// I-02: whether `file` is older than this vault's anchor (its own, L-39: another
    /// file's anchor for this id is never consulted).
    pub(super) fn below_anchor(&self, file: Option<Freshness>) -> bool {
        let (Some(id), Some(peer)) = (self.vault_id, file) else {
            return false;
        };
        let now = text::now_millis();
        local::owned(&self.settings.freshness_seen, id, self.local_tag())
            .is_some_and(|seen| seen.within(now).is_newer_than(&peer))
    }

    /// L-37: sets or clears this vault's persistent stale-file flag in settings.json; never
    /// another file's flag for this id (L-39).
    pub(super) fn set_stale_flag(&mut self, on: bool) {
        let (Some(id), Some(owner)) = (self.vault_id, self.write_owner()) else {
            return;
        };
        let stale = &mut self.settings.stale_vaults;
        let changed = if on {
            local::owned(stale, id, Some(owner.tag)).is_none()
                && local::put(stale, id, owner, local::StaleMark {})
        } else {
            local::remove_owned(stale, id, Some(owner.tag))
        };
        if changed {
            self.write_settings();
        }
    }

    /// The stale-file strip is up: the open vault is unlocked and its own flag is set
    /// (L-37, L-39). It stays through saves, merges, lock and relaunch; another vault, or
    /// another file with this id, does not show it.
    pub fn stale_strip(&self) -> bool {
        !self.locked
            && self.vault_id.is_some_and(|id| {
                local::owned(&self.settings.stale_vaults, id, self.local_tag()).is_some()
            })
    }

    /// "Keep this version" on the stale-file strip: the file now on disk becomes the
    /// baseline. The anchor is set to it (lowered: the one case besides a restore) and
    /// the flag cleared, both saved to settings.json.
    /// The vault is busy, re-keyed elsewhere, holds edits a save could not write, or
    /// vault-sync has no verified file: the strip stays and [`KEEP_NOT_YET`] says so. A
    /// dirty vault is saved first, so the anchor never lands below what is on screen.
    pub fn keep_this_version(&mut self, cx: &mut Context<Self>) {
        if !self.stale_strip() {
            return;
        }
        if self.busy.is_some() || self.sync.key_mismatch {
            return self.show_toast(KEEP_NOT_YET, cx);
        }
        if self.vault.as_ref().is_some_and(SyncedVault::is_dirty) {
            self.save_now(cx);
        }
        let file = self
            .vault
            .as_ref()
            .filter(|v| !v.is_dirty())
            .and_then(SyncedVault::on_disk_freshness);
        if !self.reset_freshness(file) {
            return self.show_toast(KEEP_NOT_YET, cx);
        }
        cx.notify();
    }

    /// Makes the anchor exactly `file` and clears the stale-file flag (Keep, restore).
    /// Returns false, changing nothing, without a verified file (`None`).
    pub(super) fn reset_freshness(&mut self, file: Option<Freshness>) -> bool {
        if file.is_none() {
            return false;
        }
        self.anchor_freshness(file, true);
        self.set_stale_flag(false);
        true
    }

    /// "Show backups" on the stale-file strip: Settings ▸ Sync & Backup. The strip stays.
    pub fn show_backups(&mut self, cx: &mut Context<Self>) {
        self.settings_tab = SYNC_TAB;
        self.open_settings(true, cx);
    }

    /// I-02, merge path: [`Self::below_anchor`], recorded in `sync.stale_file`; returns
    /// true unless the same file was already flagged (one toast per file).
    pub(super) fn check_freshness(&mut self, file: Option<Freshness>) -> bool {
        let Some(peer) = file.filter(|_| self.below_anchor(file)) else {
            return false;
        };
        let repeat = self.sync.stale_file.is_some_and(|f| f.peer == peer);
        self.sync.stale_file = Some(StaleFile { peer });
        !repeat
    }

    /// I-02: raises this vault's anchor to the file as last read or written. Called only
    /// right after this app wrote it (a successful save); vault-sync reports `None` for a
    /// file it has not authenticated, which raises nothing.
    /// Written straight to settings.json: nothing else changes, so nothing to apply.
    pub(super) fn raise_freshness(&mut self) {
        let file = self.vault.as_ref().and_then(SyncedVault::on_disk_freshness);
        self.anchor_freshness(file, false);
    }

    /// [`Self::raise_freshness`] to `file`, an authenticated file (as an unlock opened it,
    /// or a merge's `peer`), instead of the file as last read.
    pub(super) fn raise_freshness_to(&mut self, file: Option<Freshness>) {
        self.anchor_freshness(file, false);
    }

    /// Raises the anchor to `file`, or with `reset` makes it exactly `file` (a restore is a
    /// deliberate rollback, the one case that lowers it). Stamps more than a day ahead of
    /// the clock are ignored, and a stored anchor past that bound is healed (L-38).
    fn anchor_freshness(&mut self, file: Option<Freshness>, reset: bool) {
        if let (Some(id), Some(owner)) = (self.vault_id, self.write_owner()) {
            self.anchor_freshness_for(id, owner, file, reset);
        }
    }

    /// [`Self::anchor_freshness`] for vault `id` of the vault `owner`, which need not be the
    /// one showing. Another file's anchor for `id` is neither raised nor lowered (L-39).
    pub(super) fn anchor_freshness_for(
        &mut self,
        id: vault_core::Uuid,
        owner: LocalSession,
        file: Option<Freshness>,
        reset: bool,
    ) {
        let Some(file) = file else {
            return;
        };
        let now = text::now_millis();
        let map = &mut self.settings.freshness_seen;
        let current = match map.get(&id) {
            None => FreshnessSeen::default(),
            Some(_) => match local::owned(map, id, Some(owner.tag)) {
                Some(seen) => *seen,
                None => return,
            },
        };
        let base = if reset {
            Default::default()
        } else {
            current.within(now)
        };
        let raised = base.raised_within(&file, now);
        if raised != current || !map.contains_key(&id) {
            local::put(map, id, owner, raised);
            self.write_settings();
        }
    }
}
