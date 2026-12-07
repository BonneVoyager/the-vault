//! Security scan 2026-12-05 finding 61: an existing Unsaved copy covers the live vault (so
//! `lock` and `restore_from` write no new one, 03 §4/§8) only if it actually holds the live
//! state. A copy whose field or title is NEWER but DIFFERENT used to count as covering
//! (merging live into it keeps the copy's newer value, so "nothing changed"), and the live
//! value was then in no copy at all.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tempfile::TempDir;
use vault_core::{
    ExposeSecret, Field, FieldKind, Item, KdfParams, LockedVault, SecretString, UnlockedVault, Uuid,
};
use vault_sync::{LockOutcome, NoopHooks, SyncError, SyncedVault, VAULT_FILE_NAME};

const NOW: u64 = 1_700_000_000_000;
const DEV: Uuid = Uuid::from_u128(0xB0B);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

/// A saved package holding item "a" with a notes field "base", then a newer-version stub
/// over the primary so every save is blocked. Returns the item's id.
fn setup() -> (TempDir, SyncedVault, Uuid) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV,
        Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(dir.path().join("local")));
    let mut item = Item::new("a", Uuid::nil(), NOW);
    item.fields.push(Field::new(
        "notes",
        FieldKind::Notes,
        SecretString::new("base".to_owned()),
        NOW,
    ));
    let id = v.edit(|vault| vault.insert(item, NOW)).unwrap();
    v.save().unwrap();
    let bin = path.join(VAULT_FILE_NAME);
    let mut stub = fs::read(&bin).unwrap();
    stub[4..6].copy_from_slice(&u16::MAX.to_be_bytes());
    fs::write(&bin, &stub).unwrap();
    (dir, v, id)
}

fn set_notes(vault: &mut UnlockedVault, id: Uuid, value: &str, now: u64) {
    vault
        .set_field_named(id, "notes", SecretString::new(value.to_owned()), now)
        .unwrap();
}

fn set_title(vault: &mut UnlockedVault, id: Uuid, value: &str, now: u64) {
    vault
        .update(id, now, |i| i.title = value.to_owned())
        .unwrap();
}

/// Edit the live vault and see the save blocked (the vault stays dirty).
fn blocked_edit(v: &mut SyncedVault, f: impl FnOnce(&mut UnlockedVault)) {
    v.edit(f).unwrap();
    assert!(matches!(v.save(), Err(SyncError::SaveBlocked(_))));
}

/// Plant an Unsaved copy: the live vault serialized, reopened, changed by `f`, saved under a
/// newest-looking Unsaved name in this vault's local backups folder.
fn plant(v: &SyncedVault, f: impl FnOnce(&mut UnlockedVault)) -> PathBuf {
    let bytes = v.vault().unwrap().serialize();
    let mut copy = LockedVault::parse(&bytes).unwrap().unlock(&pw()).unwrap();
    f(&mut copy);
    let dir = v.backups_vault_dir().unwrap();
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("test-2026-12-01T00-00-00Z-unsaved.vault.bin");
    fs::write(&path, copy.serialize()).unwrap();
    path
}

fn preserved(outcome: LockOutcome) -> PathBuf {
    match outcome {
        LockOutcome::Snapshotted(p) => p,
        other => panic!("expected Snapshotted, got {other:?}"),
    }
}

fn open_copy(path: &Path) -> UnlockedVault {
    LockedVault::parse(&fs::read(path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap()
}

fn notes(vault: &UnlockedVault, id: Uuid) -> String {
    let field = vault.get(id).unwrap().field("notes").unwrap();
    field.value.expose_secret().to_owned()
}

fn unsaved_count(v: &SyncedVault) -> usize {
    fs::read_dir(v.backups_vault_dir().unwrap())
        .unwrap()
        .filter(|e| {
            let name = e.as_ref().unwrap().file_name();
            name.to_str().unwrap().contains("-unsaved")
        })
        .count()
}

/// (1) The copy holds a newer, different notes value: it does not hold the live one, so lock
/// writes a fresh copy that opens to the live notes.
#[test]
fn newer_conflicting_notes_in_copy_does_not_cover() {
    let (_dir, mut v, id) = setup();
    blocked_edit(&mut v, |vault| set_notes(vault, id, "live", NOW + 1_000));
    let planted = plant(&v, |copy| set_notes(copy, id, "newer", NOW + 5_000));

    let kept = preserved(v.lock());
    assert_ne!(
        kept, planted,
        "the planted copy does not hold the live notes"
    );
    assert_eq!(notes(&open_copy(&kept), id), "live");
    assert_eq!(notes(&open_copy(&planted), id), "newer");
    assert_eq!(unsaved_count(&v), 2);
}

/// (2) The same for a title attribute.
#[test]
fn newer_conflicting_title_in_copy_does_not_cover() {
    let (_dir, mut v, id) = setup();
    blocked_edit(&mut v, |vault| set_title(vault, id, "live", NOW + 1_000));
    let planted = plant(&v, |copy| set_title(copy, id, "newer", NOW + 5_000));

    let kept = preserved(v.lock());
    assert_ne!(
        kept, planted,
        "the planted copy does not hold the live title"
    );
    assert_eq!(open_copy(&kept).get(id).unwrap().title, "live");
    assert_eq!(unsaved_count(&v), 2);
}

/// (3) A copy identical to the live vault still covers: no second copy.
#[test]
fn identical_copy_still_covers() {
    let (_dir, mut v, id) = setup();
    blocked_edit(&mut v, |vault| set_notes(vault, id, "live", NOW + 1_000));
    let planted = plant(&v, |_| {});

    assert_eq!(preserved(v.lock()), planted);
    assert_eq!(unsaved_count(&v), 1);
}

/// (4) A copy holding more items than the live vault, equal on every live one, covers.
#[test]
fn superset_copy_equal_on_live_items_covers() {
    let (_dir, mut v, id) = setup();
    blocked_edit(&mut v, |vault| set_notes(vault, id, "live", NOW + 1_000));
    let planted = plant(&v, |copy| {
        copy.insert(Item::new("extra", Uuid::nil(), NOW + 2_000), NOW + 2_000);
    });

    assert_eq!(preserved(v.lock()), planted);
    assert_eq!(unsaved_count(&v), 1);
}

/// The restore path shares the check: its pre-restore Unsaved copy is written when the
/// existing one holds a newer, different value.
#[test]
fn restore_keeps_live_state_past_a_conflicting_copy() {
    let (_dir, mut v, id) = setup();
    blocked_edit(&mut v, |vault| set_notes(vault, id, "live", NOW + 1_000));
    let planted = plant(&v, |copy| set_notes(copy, id, "newer", NOW + 5_000));

    // Any restore attempt preserves first; the planted copy itself is a fine source.
    let _ = v.restore_from(&planted, &pw());
    let dir = v.backups_vault_dir().unwrap();
    let live_copies: Vec<PathBuf> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p != &planted && p.to_str().unwrap().contains("-unsaved"))
        .collect();
    assert_eq!(live_copies.len(), 1, "{live_copies:?}");
    assert_eq!(notes(&open_copy(&live_copies[0]), id), "live");
}
