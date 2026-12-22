//! The read-only backup viewer's hooks into the live vault (specs/03-sync.md §4):
//! opening the window, copying a value, copying an item across.

use std::path::PathBuf;

use gpui::{AnyWindowHandle, App, Context};
use vault_core::{Item, SecretString, UnlockedVault, Uuid};

use super::AppState;
use super::edit::edit_result;
use crate::text;

impl AppState {
    /// "Open" on a backup row: a second, read-only window that asks for the backup's
    /// password. Only while the live vault is unlocked; the window closes when it locks.
    pub fn open_backup(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if self.locked || self.vault.is_none() {
            return self.show_toast("Unlock the vault to open a backup", cx);
        }
        let state = cx.entity();
        // The card's kind and time line comes from the Settings backups list.
        let info = self.sync.backups.iter().find(|b| b.path == path).cloned();
        // Only a listed entry vault-sync tied to this vault is opened (L-04); the list
        // shows nothing else, so anything else is ignored.
        if !self.listed_and_validated(&path) {
            return;
        }
        let name = self.vault_name();
        match crate::screens::open_backup_window(state, path, info, name, cx) {
            Ok(handle) => {
                // Forget viewers the user already closed, so the list cannot grow.
                let live = cx.windows();
                self.backup_windows.retain(|h| live.contains(h));
                self.backup_windows.push(handle);
            }
            Err(e) => self.show_toast(
                format!("Could not open the backup: {}", super::error_text(&e)),
                cx,
            ),
        }
    }

    /// Closes every backup viewer window and forgets the handles.
    pub(super) fn close_backup_windows(&mut self, cx: &mut Context<Self>) {
        close_windows(std::mem::take(&mut self.backup_windows), cx);
    }

    /// The open item window pinned to `id`, if any. Forgets windows that are gone (closed
    /// by the user, or by the window itself when its item was deleted).
    pub fn item_window(&mut self, id: Uuid, cx: &App) -> Option<AnyWindowHandle> {
        let live = cx.windows();
        self.item_windows.retain(|(_, h)| live.contains(h));
        self.item_windows
            .iter()
            .find(|(item, _)| *item == id)
            .map(|(_, h)| *h)
    }

    /// Remembers a newly opened item window, so `lock` can close it.
    pub fn track_item_window(&mut self, id: Uuid, handle: AnyWindowHandle) {
        self.item_windows.push((id, handle));
    }

    /// Closes every item window and forgets the handles.
    pub(super) fn close_item_windows(&mut self, cx: &mut Context<Self>) {
        let handles = std::mem::take(&mut self.item_windows);
        close_windows(handles.into_iter().map(|(_, h)| h), cx);
    }

    /// The session a backup viewer binds its decrypted backup to: `(epoch, lock_gen)`
    /// changes whenever the live vault is closed or locked.
    pub fn session_gen(&self) -> (u64, u64) {
        (self.epoch, self.lock_gen)
    }

    /// Copies a value shown in the backup window, with the usual clear timer. Returns the
    /// clear delay in seconds. Refused, without touching the clipboard, unless the main
    /// window is active: the same guard as a copy from the main window.
    pub fn copy_value(&mut self, value: SecretString, cx: &mut Context<Self>) -> Option<u32> {
        if !self.main_active() {
            return None;
        }
        self.copy_value_for_window(value, cx)
    }

    /// "Copy to current vault" from the opened `backup`: inserts a clone of `item` under a
    /// fresh id (so it never overwrites the live item it came from) and autosaves; returns
    /// the new id (finding 69, owner decision
    /// 2026-12-05). Under the same vault key as the open vault (equal `local_state_tag`s, the
    /// test `restore_from` uses) the item is copied whole, as before. Under another key (a
    /// backup from before a key replacement) it arrives without its attachment references
    /// and their removal markers, and an image icon pointing at one of them falls back to
    /// automatic: those references name blobs and per-attachment keys the replacement
    /// retired. Record-level unknown keys never travel with a copied item (they belong to the
    /// backup's record, not to the `Item`).
    pub fn copy_backup_item(
        &mut self,
        item: &Item,
        backup: &UnlockedVault,
        cx: &mut Context<Self>,
    ) -> Option<Uuid> {
        self.copy_too_large = None;
        let live = self.vault.as_ref()?.vault()?;
        let same_key = backup.local_state_tag() == live.local_state_tag();
        if self.backup_key_is_later(backup) {
            self.show_toast(COPY_FROM_LATER_KEY, cx);
            return None;
        }
        self.copy_item(item, same_key, cx)
    }

    /// Security review 2026-12-11 L-62, restore's key-direction rule (finding 77): `backup`
    /// is under another vault key with a later `key_epoch` than the open file's, so its items
    /// would come under the retired key; "Copy to current vault" refuses it. Equal epochs
    /// stay allowed, as in restore.
    pub fn backup_key_is_later(&self, backup: &UnlockedVault) -> bool {
        self.vault
            .as_ref()
            .and_then(vault_sync::SyncedVault::vault)
            .is_some_and(|live| {
                backup.local_state_tag() != live.local_state_tag()
                    && backup.key_epoch() > live.key_epoch()
            })
    }

    fn copy_item(&mut self, item: &Item, same_key: bool, cx: &mut Context<Self>) -> Option<Uuid> {
        if !self.main_active() {
            self.show_toast("Unlock the vault to copy items into it", cx);
            return None;
        }
        let mut copy = item.clone();
        copy.id = Uuid::new_v4();
        copy.deleted_at = None;
        let dropped = if same_key {
            false
        } else {
            strip_other_key_attachments(&mut copy)
        };
        let now = text::now_millis();
        // Security review 2026-12-11 I-41: the import's size check, so a copy that would put
        // the vault past the file cap `save` enforces is refused with nothing inserted.
        let live = self.vault.as_ref()?.vault()?;
        let cap = super::transfer::import_cap();
        match super::transfer::import_over_cap(live, std::slice::from_ref(&copy), now, cap) {
            Ok(false) => {}
            Ok(true) => {
                let message = copy_too_large_message(cap);
                self.copy_too_large = Some(message.clone());
                self.show_toast(message, cx);
                return None;
            }
            Err(e) => {
                self.show_toast(format!("{COPY_FAILED}: {}", super::error_text(&e)), cx);
                return None;
            }
        }
        let title = copy.title.clone();
        // 02: `try_insert`, so an item the check above missed is refused, not a panic.
        let result = self.vault.as_mut()?.edit(|v| v.try_insert(copy, now));
        match edit_result(result) {
            Ok(id) => {
                self.vault_changed();
                self.schedule_autosave(cx);
                let message = if dropped {
                    COPIED_WITHOUT_ATTACHMENTS.to_owned()
                } else {
                    copied_message(&title)
                };
                self.show_toast(message, cx);
                Some(id)
            }
            Err(e) => {
                self.show_toast(format!("{COPY_FAILED}: {}", super::error_text(&e)), cx);
                None
            }
        }
    }
}

/// Item titles in the copy toast are cut at this many characters, as in the key-replacement
/// messages and the discard prompt.
const COPIED_TITLE_MAX: usize = 40;

/// "Copied '<title>' into the current vault", in the main window's toast and the backup
/// window. The title comes from a backup: control, bidi and invisible characters become
/// U+FFFD and it is cut at [`COPIED_TITLE_MAX`] characters.
pub fn copied_message(title: &str) -> String {
    format!(
        "Copied \u{2018}{}\u{2019} into the current vault",
        text::sanitize_line(title, COPIED_TITLE_MAX)
    )
}

/// "Copy to current vault" failed, in the main window's toast and the backup window.
pub const COPY_FAILED: &str = "Could not copy the item";

/// "Copy to current vault" refused because the vault with the copy would be over `cap`, the
/// file cap `save` enforces (I-41; owner wording 2026-12-12), in the main window's toast and
/// the backup window. The figure is built as the import refusal's.
pub fn copy_too_large_message(cap: u64) -> String {
    format!(
        "This item would make the vault too large to save (limit {} MiB). Nothing was copied.",
        super::transfer::cap_mib(cap)
    )
}

/// "Copy to current vault" refused for a backup under a later vault key than the open file's
/// (L-62; owner wording 2026-12-11), in the main window's toast and the backup window.
pub const COPY_FROM_LATER_KEY: &str = "This backup was saved after the vault key was replaced, \
     and the vault file open here still uses the earlier key. Its items cannot be copied into \
     this file.";

/// Toast for an item copied from a backup under an earlier vault key that held attachments.
pub const COPIED_WITHOUT_ATTACHMENTS: &str = "Copied to the current vault. Attachments were not \
     copied: this backup is from before the vault key was replaced.";

/// Drops what an item from under another vault key must not bring into the open vault
/// (finding 69): its attachment references, their removal markers, and an image icon naming
/// one of them (automatic again). Through the public `Item` fields: core's equivalent is
/// private to `restore_content_from`. Returns whether a reference was dropped.
fn strip_other_key_attachments(item: &mut Item) -> bool {
    let dropped: Vec<Uuid> = item.attachments.iter().map(|a| a.id).collect();
    let icon_dropped = item.icon.as_ref().is_some_and(|icon| {
        icon.kind == "image"
            && Uuid::parse_str(&icon.value).is_ok_and(|id| {
                dropped.contains(&id) || item.removed_attachments.iter().any(|m| m.id == id)
            })
    });
    if icon_dropped {
        item.icon = None;
    }
    item.attachments.clear();
    item.removed_attachments.clear();
    !dropped.is_empty()
}

/// Closes `handles`. Deferred, because `lock` can run inside one of those windows' own
/// updates; a window the user already closed is skipped.
fn close_windows(handles: impl IntoIterator<Item = AnyWindowHandle>, cx: &mut App) {
    for handle in handles {
        cx.defer(move |cx| {
            handle
                .update(cx, |_, window, _| window.remove_window())
                .ok();
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use gpui::{AppContext as _, Entity, TestAppContext};
    use vault_core::{ExposeSecret as _, ItemIcon, KdfParams, LockedVault};
    use vault_sync::{NoopHooks, ResealControl, SyncedVault};

    use super::*;

    const PW: &str = "correct horse";

    fn secret(s: &str) -> SecretString {
        SecretString::new(s.to_owned())
    }

    /// A live vault holding "Docs" with two attachments and an image icon on the first, a
    /// backup of it, and (with `rotate`) a key replacement after the backup. Returns the
    /// state, the backup opened with its password and the item's id.
    fn setup(
        dir: &std::path::Path,
        rotate: bool,
        cx: &mut TestAppContext,
    ) -> (Entity<AppState>, UnlockedVault, Uuid) {
        let mut vault = SyncedVault::create(
            &dir.join("t.vault"),
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        crate::state::test_backups_root(&mut vault);
        let now = text::now_millis();
        let id = vault
            .edit(|v| {
                let mut item = Item::new("Docs", Uuid::nil(), now);
                item.fields = vec![vault_core::Field::new(
                    "password",
                    vault_core::FieldKind::Password,
                    secret("first password"),
                    now,
                )];
                let id = v.insert(item, now);
                // The replaced value goes to the item's history.
                v.set_field_named(id, "password", secret("second password"), now + 1)
                    .unwrap();
                id
            })
            .unwrap();
        let a = vault
            .add_attachment(id, "a.png", &b"first"[..], 5, now)
            .unwrap();
        vault
            .add_attachment(id, "b.txt", &b"second"[..], 6, now)
            .unwrap();
        // A third one removed again: the item carries its removal marker.
        let gone = vault
            .add_attachment(id, "c.txt", &b"third"[..], 5, now)
            .unwrap();
        vault.remove_attachment(id, gone, now).unwrap();
        vault
            .edit(|v| {
                v.update(id, now + 1, |i| {
                    i.icon = Some(ItemIcon::new("image", a.to_string()));
                })
            })
            .unwrap()
            .unwrap();
        vault.save().unwrap();
        let backup_path = vault.backup_now().unwrap();
        if rotate {
            vault
                .rotate_key(&secret(PW), None, None, text::now_millis(), &mut |_| {
                    ResealControl::Continue
                })
                .unwrap();
        }
        let backup = LockedVault::parse(&std::fs::read(backup_path).unwrap())
            .unwrap()
            .unlock(&secret(PW))
            .unwrap();
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, _| s.install_unlocked_for_tests(vault));
        (state, backup, id)
    }

    /// Finding 69: from a backup under the replaced key, the copy carries no attachment
    /// reference, no removal marker and no image icon naming one, and the toast says why.
    #[gpui::test]
    fn copy_from_a_backup_under_an_earlier_key_drops_its_attachments(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, backup, id) = setup(dir.path(), true, cx);
        let item = backup.get(id).unwrap().clone();
        assert_eq!(item.attachments.len(), 2);
        assert_eq!(item.removed_attachments.len(), 1);
        let copy = state
            .update(cx, |s, cx| s.copy_backup_item(&item, &backup, cx))
            .expect("copied");
        state.read_with(cx, |s, _| {
            let v = s.vault.as_ref().unwrap().vault().unwrap();
            let c = v.get(copy).unwrap();
            assert!(c.attachments.is_empty());
            assert!(c.removed_attachments.is_empty());
            assert!(c.icon.is_none(), "automatic icon");
            assert_eq!(c.title, "Docs");
            // Everything else of the item survives the strip.
            let fields = |i: &Item| {
                i.fields
                    .iter()
                    .map(|f| (f.id, f.name.clone(), f.value.expose_secret().to_owned()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(fields(c), fields(&item));
            assert_eq!(c.fields[0].value.expose_secret(), "second password");
            let history = |i: &Item| {
                i.history
                    .iter()
                    .map(|h| (h.replaced_at, h.value.expose_secret().to_owned()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(history(&item).len(), 1);
            assert_eq!(history(c), history(&item));
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "Copied to the current vault. Attachments were not copied: this backup is from \
                 before the vault key was replaced."
            );
        });
    }

    /// L-62 (security review 2026-12-11): a backup under a LATER key than the open file's
    /// (the file was replaced by one from before a key replacement) is refused, as restore
    /// refuses it (finding 77): nothing is inserted.
    #[gpui::test]
    fn copy_from_a_later_key_backup_is_refused(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.vault");
        let mut vault = SyncedVault::create(
            &path,
            &secret(PW),
            KdfParams::for_tests(),
            Uuid::new_v4(),
            Arc::new(NoopHooks),
        )
        .unwrap();
        crate::state::test_backups_root(&mut vault);
        let now = text::now_millis();
        let id = vault
            .edit(|v| v.insert(Item::new("Docs", Uuid::nil(), now), now))
            .unwrap();
        vault.save().unwrap();
        let old_file = std::fs::read(path.join("vault.bin")).unwrap();
        vault
            .rotate_key(&secret(PW), None, None, text::now_millis(), &mut |_| {
                ResealControl::Continue
            })
            .unwrap();
        let backup_path = vault.backup_now().unwrap();
        drop(vault);
        // The file from before the replacement put back, then opened.
        std::fs::write(path.join("vault.bin"), &old_file).unwrap();
        let mut live = SyncedVault::open(&path, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
        live.unlock(&secret(PW)).unwrap();
        let backup = LockedVault::parse(&std::fs::read(backup_path).unwrap())
            .unwrap()
            .unlock(&secret(PW))
            .unwrap();
        let live_epoch = live.vault().unwrap().key_epoch();
        assert!(
            backup.key_epoch() > live_epoch,
            "the backup is under the later key"
        );
        let state = cx.new(|_| AppState::new(Uuid::new_v4(), Vec::new(), false));
        state.update(cx, |s, _| s.install_unlocked_for_tests(live));
        let item = backup.get(id).unwrap().clone();
        let copied = state.update(cx, |s, cx| s.copy_backup_item(&item, &backup, cx));
        assert!(copied.is_none());
        state.read_with(cx, |s, _| {
            let v = s.vault.as_ref().unwrap().vault().unwrap();
            assert_eq!(v.items().count(), 1, "nothing inserted");
            assert!(!s.vault.as_ref().unwrap().is_dirty());
            assert!(s.backup_key_is_later(&backup));
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "This backup was saved after the vault key was replaced, and the vault file \
                 open here still uses the earlier key. Its items cannot be copied into this file."
            );
        });
    }

    /// I-41: a copy that would take the vault past the file cap `save` enforces is refused
    /// with the import's check, the generic copy failure said and nothing inserted; under
    /// the cap the same copy goes in.
    #[gpui::test]
    fn copy_over_the_file_cap_is_refused(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, backup, id) = setup(dir.path(), false, cx);
        let item = backup.get(id).unwrap().clone();
        let (count, size) = state.read_with(cx, |s, _| {
            let v = s.vault.as_ref().unwrap().vault().unwrap();
            (v.items().count(), v.serialized_len() as u64)
        });
        state.update(cx, |s, _| s.vault.as_mut().unwrap().save().unwrap());
        let copied = super::super::transfer::with_import_cap(size, || {
            state.update(cx, |s, cx| s.copy_backup_item(&item, &backup, cx))
        });
        assert!(copied.is_none());
        state.read_with(cx, |s, _| {
            let v = s.vault.as_ref().unwrap().vault().unwrap();
            assert_eq!(v.items().count(), count, "nothing inserted");
            assert!(!s.vault.as_ref().unwrap().is_dirty());
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                copy_too_large_message(size)
            );
        });
        // The approved words at the production cap, its figure built as the import's.
        assert_eq!(
            copy_too_large_message(vault_sync::MAX_VAULT_FILE_SIZE),
            "This item would make the vault too large to save (limit 64 MiB). Nothing was copied."
        );
        let copied = super::super::transfer::with_import_cap(size * 2, || {
            state.update(cx, |s, cx| s.copy_backup_item(&item, &backup, cx))
        });
        assert!(copied.is_some(), "fits under a larger cap");
    }

    /// The same key: copied whole, as before (references and icon kept, the old toast).
    #[gpui::test]
    fn copy_from_a_same_key_backup_keeps_its_attachments(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, backup, id) = setup(dir.path(), false, cx);
        let item = backup.get(id).unwrap().clone();
        let copy = state
            .update(cx, |s, cx| s.copy_backup_item(&item, &backup, cx))
            .expect("copied");
        state.read_with(cx, |s, _| {
            let v = s.vault.as_ref().unwrap().vault().unwrap();
            let c = v.get(copy).unwrap();
            let ids = |i: &Item| i.attachments.iter().map(|a| a.id).collect::<Vec<_>>();
            assert_eq!(ids(c), ids(&item));
            assert_eq!(c.icon, item.icon);
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "Copied \u{2018}Docs\u{2019} into the current vault"
            );
        });
    }

    /// Finding 76: a backup item's title appended to a standing danger toast is shown while
    /// unlocked and gone after a lock; the danger text stays.
    #[gpui::test]
    fn copied_title_appended_to_a_danger_toast_is_dropped_at_lock(cx: &mut TestAppContext) {
        use crate::state::{LOCK_LOST, Toast};
        let dir = tempfile::tempdir().unwrap();
        let (state, backup, id) = setup(dir.path(), false, cx);
        let mut item = backup.get(id).unwrap().clone();
        item.title = "Zebra".into();
        state.update(cx, |s, cx| {
            s.set_toast(Toast::danger(LOCK_LOST));
            s.copy_backup_item(&item, &backup, cx).expect("copied");
            let toast = s.toast.as_ref().unwrap();
            assert!(toast.danger);
            assert!(toast.message.starts_with(LOCK_LOST), "{}", toast.message);
            assert!(toast.message.contains("Zebra"), "{}", toast.message);
            s.lock(cx);
        });
        cx.run_until_parked();
        state.read_with(cx, |s, _| {
            assert!(s.locked);
            let toast = s.toast.as_ref().expect("the danger toast stays");
            assert!(toast.danger);
            assert_eq!(toast.message.as_ref(), LOCK_LOST);
            assert!(
                s.pending_unlock_toast
                    .as_ref()
                    .is_none_or(|t| !t.message.contains("Zebra"))
            );
        });
    }

    /// The copied title from a backup is drawn sanitised and cut, in both windows' text.
    #[gpui::test]
    fn copied_title_is_sanitised_and_cut(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, backup, id) = setup(dir.path(), false, cx);
        let mut item = backup.get(id).unwrap().clone();
        item.title = format!("a\u{202e}b\u{7}{}", "x".repeat(60));
        state.update(cx, |s, cx| s.copy_backup_item(&item, &backup, cx));
        let want = format!(
            "Copied \u{2018}a\u{fffd}b\u{fffd}{}\u{2026}\u{2019} into the current vault",
            "x".repeat(36)
        );
        assert_eq!(copied_message(&item.title), want);
        state.read_with(cx, |s, _| {
            assert_eq!(s.toast.as_ref().unwrap().message.as_ref(), want);
        });
    }

    /// An item without attachments from an earlier-key backup: the usual toast.
    #[gpui::test]
    fn earlier_key_item_without_attachments_keeps_the_usual_toast(cx: &mut TestAppContext) {
        let dir = tempfile::tempdir().unwrap();
        let (state, backup, id) = setup(dir.path(), true, cx);
        let mut item = backup.get(id).unwrap().clone();
        item.attachments.clear();
        item.icon = None;
        state.update(cx, |s, cx| s.copy_backup_item(&item, &backup, cx));
        state.read_with(cx, |s, _| {
            assert_eq!(
                s.toast.as_ref().unwrap().message.as_ref(),
                "Copied \u{2018}Docs\u{2019} into the current vault"
            );
        });
    }
}
