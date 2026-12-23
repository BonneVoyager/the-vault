//! Repair for a package whose `.lock` or `vault.bin` is not a regular file (security
//! review 2026-11-28 L-33, owner decision 2026-11-30): on the choose card, where `open`
//! refuses such a package, and through the save-blocked strip of an open session.

use std::path::{Path, PathBuf};

use gpui::{Context, SharedString};
use vault_sync::{SyncError, SyncedVault, VAULT_FILE_NAME};

use super::{AppState, Busy, Outcome, bounded_text, sync};

/// The package's save-lock file (vault-sync's `lock.rs`).
const LOCK_FILE_NAME: &str = ".lock";

/// Status text when the retry after Repair finds no `vault.bin` (the damaged entry was a
/// folder of that name, now moved aside).
pub const REPAIRED_NO_VAULT: &str = "The damaged entry was moved aside, but this package has no \
     vault file. Restore a backup from ~/Library/Application Support/dev.vault.app/backups in \
     Finder, or open another vault.";

/// Toast when Repair found nothing to move.
pub const NOTHING_TO_REPAIR: &str = "Nothing to repair.";

/// The choose card's Repair offer.
#[derive(Debug, Clone, PartialEq)]
pub struct OpenRepair {
    /// The path the user opened, opened again after a repair that moved something.
    pub open: PathBuf,
    /// The package directory to repair: the parent of the refused entry.
    pub package: PathBuf,
    /// The card's message the link belongs to.
    pub message: SharedString,
}

/// True for the two entries Repair fixes at open: `.lock` and `vault.bin`.
fn is_repairable_entry(entry: &Path) -> bool {
    entry
        .file_name()
        .is_some_and(|n| n == LOCK_FILE_NAME || n == VAULT_FILE_NAME)
}

/// The package to repair for an `UnsafePackageEntry(entry)` refused while opening
/// `opened`, if `entry` is one Repair moves aside and sits directly in that package:
/// `opened` itself, or its resolved path (`open` resolves a symlinked package).
pub(super) fn repairable_package(entry: &Path, opened: &Path) -> Option<PathBuf> {
    if !is_repairable_entry(entry) {
        return None;
    }
    let parent = entry.parent().filter(|p| !p.as_os_str().is_empty())?;
    let same = parent == opened || std::fs::canonicalize(opened).is_ok_and(|r| r == parent);
    same.then(|| parent.to_owned())
}

/// Strip text for a broken `.lock` or `vault.bin` in the open vault's package.
pub fn unsafe_package_entry_message(entry: &Path) -> String {
    let name = bounded_text::disk_name(entry);
    format!(
        "Not saving: \u{201c}{name}\u{201d} inside the vault package is not a regular file. \
         Repair moves it aside."
    )
}

/// Toast for a failed Repair (both paths): the save lock held by another process keeps
/// its friendly text, as `open` and `unlock` word it; anything else is named.
pub(super) fn repair_failed_message(e: &SyncError) -> String {
    match e {
        SyncError::SaveLockTimeout(_) => sync::SAVE_BUSY.into(),
        e => format!(
            "Could not repair the vault package: {}",
            bounded_text::error_text(e)
        ),
    }
}

impl AppState {
    /// The choose card's Repair offer, while its message is the one showing.
    pub fn open_repair_shown(&self) -> Option<&OpenRepair> {
        self.open_repair
            .as_ref()
            .filter(|r| self.error.as_ref() == Some(&r.message))
    }

    /// The refused entry when `e` names this session's own `.lock` or `vault.bin` as not
    /// a regular file (a save or restore refused over it).
    pub(super) fn session_broken_entry(&self, e: &SyncError) -> Option<PathBuf> {
        let SyncError::UnsafePackageEntry(entry) = e else {
            return None;
        };
        let package = self.vault.as_ref()?.path();
        (is_repairable_entry(entry) && entry.parent() == Some(package)).then(|| entry.clone())
    }

    /// "Repair" on the choose card: moves the broken entries aside without opening the
    /// vault, then opens it again if anything moved.
    pub fn repair_open_package(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.refuse_while_replacing(cx) {
            return;
        }
        let Some(offer) = self.open_repair_shown().cloned() else {
            return;
        };
        let package = offer.package.clone();
        self.run_bg_cx(
            Busy::RepairingPackage,
            cx,
            move || SyncedVault::repair_package_at(&package),
            move |this, result, outcome, cx| {
                if outcome == Outcome::Closed {
                    return;
                }
                match result {
                    Ok(moved) if !moved.is_empty() => {
                        let n = moved.len();
                        // After: opening closes (locks) first, which clears the toast.
                        this.open_vault_at(offer.open, true, cx);
                        this.show_toast(format!("Moved {n} item(s) aside; opening the vault."), cx);
                    }
                    other => {
                        // The task start cleared the message: put it and its link back.
                        this.error = Some(offer.message.clone());
                        this.open_repair = Some(offer);
                        match other {
                            Ok(_) => this.show_toast(NOTHING_TO_REPAIR, cx),
                            Err(e) => this.show_toast(repair_failed_message(&e), cx),
                        }
                    }
                }
            },
        );
    }

    /// "Repair" on the save-blocked strip (L-05, L-33): vault-sync renames a planted
    /// non-folder `backups` or `attachments` entry, or a non-regular `.lock` or `vault.bin`,
    /// aside (never deletes), then the dirty vault saves (recreating a moved `vault.bin`).
    /// Runs on the main thread like delete: one or two renames, under the save lock (which
    /// can wait up to its 10 s timeout if another process is writing).
    pub fn repair_vault_package(&mut self, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(vault) = self.vault.as_mut() else {
            return;
        };
        let result = vault.repair_package();
        self.refresh_backups();
        match result {
            Ok(moved) if !moved.is_empty() => {
                self.sync.save_failing = false;
                self.clear_save_blocked();
                let n = moved.len();
                self.show_toast(format!("Moved {n} item(s) aside; saving again."), cx);
                if !self.locked {
                    self.save_now(cx);
                }
            }
            Ok(_) => self.show_toast(NOTHING_TO_REPAIR, cx),
            Err(e) => self.show_toast(super::package_repair::repair_failed_message(&e), cx),
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only `.lock` and `vault.bin` are offered Repair at open; the package is the
    /// entry's parent.
    #[test]
    fn only_lock_and_vault_file_are_repairable() {
        let pkg = Path::new("/x/P.vault");
        for name in [".lock", "vault.bin"] {
            assert_eq!(
                repairable_package(&pkg.join(name), pkg),
                Some(pkg.to_owned())
            );
            // In another folder than the one opened: never offered.
            let other = Path::new("/x/Other.vault").join(name);
            assert_eq!(repairable_package(&other, pkg), None, "{name}");
            let nested = pkg.join("backups").join(name);
            assert_eq!(repairable_package(&nested, pkg), None, "{name}");
        }
        for name in [
            "backups",
            "attachments",
            "vault.bin.tmp",
            "x.lock",
            "Vault.bin",
        ] {
            assert_eq!(repairable_package(&pkg.join(name), pkg), None, "{name}");
        }
        let bare = repairable_package(Path::new(".lock"), Path::new(""));
        assert_eq!(bare, None, "no package");
    }

    #[test]
    fn strip_text_names_the_entry() {
        assert_eq!(
            unsafe_package_entry_message(Path::new("/x/P.vault/.lock")),
            "Not saving: \u{201c}.lock\u{201d} inside the vault package is not a regular \
             file. Repair moves it aside."
        );
    }
}
