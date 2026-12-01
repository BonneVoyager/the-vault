//! This Mac's backups folder (owner decision 2026-12-01): every vault keeps its snapshots
//! and Unsaved copies in `<support dir>/backups/<vault id>/` (vault-sync adds the id),
//! never inside the synced package. Unsaved copies written by earlier builds to
//! `<support dir>/unsaved/<vault id>/` are moved there when the vault opens.

use std::fs;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};

use vault_core::Uuid;
use vault_sync::SyncedVault;

use super::AppState;

/// The backups root under the support folder.
pub(super) const BACKUPS: &str = "backups";

/// The Unsaved folder of earlier builds under the support folder.
const OLD_UNSAVED: &str = "unsaved";

/// Subfolder of both for sessions that do not own their vault id's local state (another
/// file with the same vault id): the owner's `<vault id>` folder is never written, listed
/// or pruned by them, so a foreign file's retention cannot delete the owner's snapshots.
const FOREIGN: &str = "other";

/// A vault about to be unlocked writes no backup until the unlock is judged: whatever the
/// unlock thread writes (merge write-back, format upgrade) skips its snapshot, which the
/// next save takes ([`AppState::claim_local`] sets the root then).
pub(super) fn unclaimed(vault: &mut SyncedVault) {
    vault.set_backups_dir(None);
}

impl AppState {
    /// The backups root for the current session, the one place that decides it: none until
    /// an unlock (or a create) has claimed this session ([`AppState::claim_local`]), then
    /// the owner's, or, while some entry of this vault id is another file's, a separate
    /// subfolder. `None` without a support folder.
    pub(super) fn session_backups_root(&self) -> Option<PathBuf> {
        self.local?;
        self.backups_root_for(self.local_foreign())
    }

    /// The owner's backups root, or the separate one for another file's session.
    pub(super) fn backups_root_for(&self, foreign: bool) -> Option<PathBuf> {
        let root = self.local_dir.as_ref()?.join(BACKUPS);
        Some(if foreign { root.join(FOREIGN) } else { root })
    }

    /// Points the open vault at [`Self::session_backups_root`] and moves this session's
    /// Unsaved copies from an earlier build into it.
    pub(super) fn apply_backups_root(&mut self) {
        let root = self.session_backups_root();
        if let (Some(local), Some(root), Some(id)) = (&self.local_dir, &root, self.vault_id) {
            let old = local.join(OLD_UNSAVED);
            let from = if self.local_foreign() {
                old.join(FOREIGN)
            } else {
                old.clone()
            };
            move_old_unsaved(&from, root, id, &old);
        }
        if let Some(vault) = self.vault.as_mut() {
            vault.set_backups_dir(root);
        }
    }
}

/// Moves the regular files of `<from>/<id>/` into `<root>/<id>/` (created 0700), never
/// replacing a file there and never following a symlink, then removes the emptied folders
/// up to and including `base`. Best effort and silent: whatever cannot move stays put.
pub(super) fn move_old_unsaved(from: &Path, root: &Path, id: Uuid, base: &Path) {
    let old = from.join(id.to_string());
    let is_dir = |p: &Path| fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    if !is_dir(&old) {
        return;
    }
    let Ok(entries) = fs::read_dir(&old) else {
        return;
    };
    let new = root.join(id.to_string());
    for entry in entries.flatten() {
        // `file_type` does not follow a symlink: links and folders stay where they are.
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        if !is_dir(&new) {
            let _ = fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&new);
            // Not created, or a symlink in its place: vault-sync refuses that folder too.
            if !is_dir(&new) {
                return;
            }
        }
        // A hard link fails on an existing name, so nothing there is replaced.
        let to = new.join(entry.file_name());
        if fs::hard_link(entry.path(), &to).is_ok() {
            let _ = fs::remove_file(entry.path());
        }
    }
    for dir in old.ancestors().take_while(|d| d.starts_with(base)) {
        if fs::remove_dir(dir).is_err() {
            break;
        }
    }
}
