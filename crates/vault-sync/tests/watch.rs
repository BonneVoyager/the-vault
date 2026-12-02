//! Watcher-driven reconciliation (03 §1, §3, §6, §9): two instances on one package, conflicted
//! packages, corruption, changes while locked, key rotation by another device.
//!
//! Flakiness guards: every wait is a deadline loop around `poll()` (never a bare sleep for a
//! positive assertion); planted files are written to a hidden tmp name and renamed in, and
//! planted packages are filled under a hidden name and renamed in, so the watcher never sees a
//! half-written `vault.bin`; the only fixed waits are the negative checks, which wait several
//! debounce windows.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::format::VaultFile;
use vault_core::{
    ExposeSecret, Field, FieldKind, Item, KdfParams, LockedVault, SecretString, UnlockedVault, Uuid,
};
use vault_sync::{
    BackupKind, BeforeWrite, DEBOUNCE, LockOutcome, NoopHooks, SaveBlocked, SyncError, SyncEvent,
    SyncedVault, VAULT_FILE_NAME,
};

const T0: u64 = 1_700_000_000_000;
const DEADLINE: Duration = Duration::from_secs(20);

/// Wall-clock milliseconds, for core calls that stamp the header (`now`), so the stamp is
/// newer than the one `create` set.
fn wall_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s.to_owned())
}

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);

/// Collects events from one subscription across polls.
struct Events {
    rx: Receiver<SyncEvent>,
    seen: Vec<SyncEvent>,
}

impl Events {
    fn new(v: &SyncedVault) -> Self {
        Self {
            rx: v.subscribe(),
            seen: Vec::new(),
        }
    }
    fn pump(&mut self) {
        self.seen.extend(self.rx.try_iter());
    }
    fn any(&self, f: impl Fn(&SyncEvent) -> bool) -> bool {
        self.seen.iter().any(f)
    }
    fn count(&self, f: impl Fn(&SyncEvent) -> bool) -> usize {
        self.seen.iter().filter(|e| f(e)).count()
    }
}

/// Poll-and-check until `done` holds or the deadline passes.
fn wait_until(mut done: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < DEADLINE {
        if done() {
            return true;
        }
        thread::sleep(Duration::from_millis(25));
    }
    done()
}

/// Device A creates the vault with one login (username + password), saves, and device B opens
/// and unlocks it. Neither is watching yet. The returned path is the package's `vault.bin`.
fn two_devices() -> (TempDir, PathBuf, SyncedVault, SyncedVault, Uuid) {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join("test.vault");
    let mut a = SyncedVault::create(
        &package,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    let id = a
        .edit(|v| {
            let mut item = Item::new("mail", Uuid::nil(), T0);
            item.fields
                .push(Field::new("username", FieldKind::Text, secret("alice"), T0));
            item.fields.push(Field::new(
                "password",
                FieldKind::Password,
                secret("hunter2"),
                T0,
            ));
            v.insert(item, T0)
        })
        .unwrap();
    a.save().unwrap();
    let mut b = SyncedVault::open(&package, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.set_backups_dir(Some(dir.path().join("local-b")));
    b.unlock(&pw()).unwrap();
    (dir, package.join(VAULT_FILE_NAME), a, b, id)
}

/// Nothing of an absorbed copy is kept in `package` (owner decision 2026-12-01): no
/// `backups/` is created, and no per-file conflicted copy is left beside `vault.bin`.
fn no_conflicts_kept(package: &Path) -> bool {
    !package.join("backups").exists()
        && fs::read_dir(package).unwrap().all(|e| {
            let name = e.unwrap().file_name();
            let name = name.to_str().unwrap();
            !(name.starts_with("vault ") && name.ends_with(".bin"))
        })
}

/// The id of item `id`'s field labelled `name`, resolved once; every comparison after that
/// goes by id (03 §5: fields are identified by `field.id`, never by name).
fn fid(v: &SyncedVault, id: Uuid, name: &str) -> Uuid {
    v.vault().unwrap().get(id).unwrap().field(name).unwrap().id
}

/// Value of field `field_id` of live item `id`.
fn field(v: &SyncedVault, id: Uuid, field_id: Uuid) -> Option<String> {
    let item = v.vault()?.get(id)?;
    if item.is_deleted() {
        return None;
    }
    Some(item.field_by_id(field_id)?.value.expose_secret().clone())
}

fn is_deleted(v: &SyncedVault, id: Uuid) -> bool {
    v.vault().unwrap().get(id).is_some_and(|i| i.is_deleted())
}

fn titles(v: &SyncedVault) -> Vec<String> {
    let mut t: Vec<String> = v
        .vault()
        .unwrap()
        .items()
        .map(|i| i.title.clone())
        .collect();
    t.sort();
    t
}

/// Write `bytes` at `dst` atomically via a hidden tmp name the watcher ignores.
fn plant(dst: &Path, bytes: &[u8]) {
    let tmp = dst.with_file_name(".planting.tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, dst).unwrap();
}

/// Put a package holding `vault.bin` = `bytes` at `dst` in one rename (filled under a hidden
/// name first). An existing package there is swapped out in the same instant and deleted.
fn plant_package(dst: &Path, bytes: &[u8]) {
    let staging = dst.with_file_name(".staging-package");
    fs::create_dir(&staging).unwrap();
    fs::write(staging.join(VAULT_FILE_NAME), bytes).unwrap();
    let old = dst.with_file_name(".old-package");
    let replaced = dst.exists();
    if replaced {
        fs::rename(dst, &old).unwrap();
    }
    fs::rename(&staging, dst).unwrap();
    if replaced {
        fs::remove_dir_all(&old).unwrap();
    }
}

/// Poll for several debounce windows; returns the number of signals drained.
fn drain_for(v: &mut SyncedVault, windows: u32) -> usize {
    let mut drained = 0;
    let until = Instant::now() + DEBOUNCE * windows;
    while Instant::now() < until {
        drained += v.poll();
        thread::sleep(Duration::from_millis(25));
    }
    drained
}

fn on_disk(path: &Path) -> LockedVault {
    LockedVault::parse(&fs::read(path).unwrap()).unwrap()
}

fn merged(e: &SyncEvent) -> bool {
    matches!(e, SyncEvent::Merged(_))
}

#[test]
fn synced_vault_is_send() {
    fn assert_send<T: Send>() {}
    assert_send::<SyncedVault>();
}

#[test]
fn two_devices_converge_on_field_edits() {
    let (_dir, path, mut a, mut b, id) = two_devices();
    a.start_watching().unwrap();
    b.start_watching().unwrap();
    let (mut ea, mut eb) = (Events::new(&a), Events::new(&b));
    let (user, pass) = (fid(&a, id, "username"), fid(&a, id, "password"));

    a.edit(|v| v.set_field(id, user, secret("alice@a"), T0 + 1_000))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    b.edit(|v| v.set_field(id, pass, secret("b-pass"), T0 + 2_000))
        .unwrap()
        .unwrap();
    b.save().unwrap();

    let both = |v: &SyncedVault| {
        field(v, id, user).as_deref() == Some("alice@a")
            && field(v, id, pass).as_deref() == Some("b-pass")
    };
    assert!(
        wait_until(|| {
            a.poll();
            b.poll();
            ea.pump();
            eb.pump();
            both(&a) && both(&b)
        }),
        "did not converge"
    );
    // The file on disk carries both edits too (whoever merged last saved it).
    assert!(wait_until(|| {
        a.poll();
        b.poll();
        let mut disk = on_disk(&path).unlock(&pw()).unwrap();
        disk.set_device_id(DEV_A);
        let item = disk.get(id).unwrap();
        item.field_by_id(user).unwrap().value.expose_secret() == "alice@a"
            && item.field_by_id(pass).unwrap().value.expose_secret() == "b-pass"
    }));
    ea.pump();
    eb.pump();
    assert!(ea.any(merged), "A got no Merged");
    assert!(eb.any(merged), "B got no Merged");
    assert!(!a.is_dirty() && !b.is_dirty());
}

/// I-02: `Freshness` reads the plaintext stamps of a parsed file, and `Merged` carries the
/// merged-in file's values.
#[test]
fn merged_carries_the_peer_freshness() {
    let (_dir, path, mut a, mut b, id) = two_devices();
    let disk = on_disk(&path);
    let fresh = vault_sync::Freshness::of(&disk);
    let (_, item_at) = disk.item_summaries().next().unwrap();
    assert_eq!(fresh.item_count, 1);
    assert_eq!(fresh.max_item_modified_at, Some(item_at));
    assert!(fresh.slots_modified_at.is_some());
    assert_eq!(fresh.slots_modified_at, disk.header().slots_modified_at);
    assert_eq!(a.on_disk_freshness(), Some(fresh));
    assert_eq!(b.on_disk_freshness(), Some(fresh));

    b.start_watching().unwrap();
    let mut eb = Events::new(&b);
    let user = fid(&a, id, "username");
    a.edit(|v| v.set_field(id, user, secret("alice@a"), T0 + 7_000))
        .unwrap()
        .unwrap();
    a.edit(|v| v.insert(Item::new("second", Uuid::nil(), T0 + 8_000), T0 + 8_000))
        .unwrap();
    a.save().unwrap();
    let written = a.on_disk_freshness().unwrap();
    assert_eq!(written, vault_sync::Freshness::of(&on_disk(&path)));
    assert_eq!(written.item_count, 2);
    assert!(written.max_item_modified_at >= Some(T0 + 8_000));
    assert!(wait_until(|| {
        b.poll();
        eb.pump();
        eb.any(merged)
    }));
    let peer = eb
        .seen
        .iter()
        .find_map(|e| match e {
            SyncEvent::Merged(m) => Some(m.peer),
            _ => None,
        })
        .unwrap();
    assert_eq!(peer, written);
    assert_eq!(b.on_disk_freshness(), Some(written));
}

fn delete_vs_edit(delete_at: u64, edit_at: u64) -> (SyncedVault, SyncedVault, Uuid, Uuid, TempDir) {
    let (dir, _path, mut a, mut b, id) = two_devices();
    let pass = fid(&a, id, "password");
    a.start_watching().unwrap();
    b.start_watching().unwrap();
    // Order of the writes on disk is fixed (A then B); the timestamps decide the winner.
    a.edit(|v| v.delete(id, delete_at)).unwrap().unwrap();
    a.save().unwrap();
    b.edit(|v| v.set_field(id, pass, secret("edited"), edit_at))
        .unwrap()
        .unwrap();
    b.save().unwrap();
    (a, b, id, pass, dir)
}

#[test]
fn edit_after_delete_wins() {
    let (mut a, mut b, id, pass, _dir) = delete_vs_edit(T0 + 1_000, T0 + 2_000);
    assert!(wait_until(|| {
        a.poll();
        b.poll();
        field(&a, id, pass).as_deref() == Some("edited")
            && field(&b, id, pass).as_deref() == Some("edited")
    }));
}

#[test]
fn delete_after_edit_wins() {
    let (mut a, mut b, id, _pass, _dir) = delete_vs_edit(T0 + 2_000, T0 + 1_000);
    assert!(wait_until(|| {
        a.poll();
        b.poll();
        is_deleted(&a, id) && is_deleted(&b, id)
    }));
}

#[test]
fn own_save_is_not_merged() {
    let (_dir, _path, mut a, _b, id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let user = fid(&a, id, "username");
    a.edit(|v| v.set_field(id, user, secret("x"), T0 + 1_000))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let mut drained = 0;
    let until = Instant::now() + DEBOUNCE * 5;
    while Instant::now() < until {
        drained += a.poll();
        thread::sleep(Duration::from_millis(25));
    }
    ea.pump();
    assert!(drained > 0, "watcher never reported our own write");
    assert!(
        ea.seen
            .iter()
            .all(|e| matches!(e, SyncEvent::BackupTaken(_))),
        "{:?}",
        ea.seen
    );
}

/// Item `id`'s fields as `(id, name, value)`, or `None` if the item is gone or deleted.
fn fields_of(v: &SyncedVault, id: Uuid) -> Option<Vec<(Uuid, String, String)>> {
    let item = v.vault()?.get(id)?;
    if item.is_deleted() {
        return None;
    }
    Some(
        item.fields
            .iter()
            .map(|f| (f.id, f.name.clone(), f.value.expose_secret().clone()))
            .collect(),
    )
}

/// Field ids and names only (never values) for assertion messages.
fn names(v: &SyncedVault, id: Uuid) -> Option<Vec<(Uuid, String)>> {
    fields_of(v, id).map(|f| f.into_iter().map(|(i, n, _)| (i, n)).collect())
}

/// Rename field `field_id` of item `id` to `name` through `update` (a rename is an edit of the
/// same field, 02 "update").
fn rename(v: &mut SyncedVault, id: Uuid, field_id: Uuid, name: &str, now: u64) {
    v.edit(|v| {
        v.update(id, now, |item| {
            item.fields
                .iter_mut()
                .find(|f| f.id == field_id)
                .unwrap()
                .name = name.to_owned();
        })
    })
    .unwrap()
    .unwrap();
}

/// Poll both devices until `done` holds on each and neither is dirty.
fn converge(
    a: &mut SyncedVault,
    b: &mut SyncedVault,
    id: Uuid,
    done: impl Fn(&SyncedVault) -> bool,
) {
    assert!(
        wait_until(|| {
            a.poll();
            b.poll();
            done(a) && done(b) && !a.is_dirty() && !b.is_dirty()
        }),
        "did not converge: A {:?} / B {:?}",
        names(a, id),
        names(b, id),
    );
}

/// 03 §5: a rename on A and a value edit on B of the same field stay one field (same id, no
/// "deleted + added" duplicate). Concurrently, the field is merged whole by `modified_at`
/// (the later value edit carries the old name); once B has merged the rename, its next value
/// edit keeps the new name, so both devices end with the new name and the new value.
#[test]
fn rename_and_value_edit_stay_one_field() {
    let (_dir, _path, mut a, mut b, id) = two_devices();
    let pass = fid(&a, id, "password");
    a.start_watching().unwrap();
    b.start_watching().unwrap();

    // Concurrent: A renames at T0+1s, B (not yet aware) edits the value at T0+2s.
    rename(&mut a, id, pass, "pin", T0 + 1_000);
    a.save().unwrap();
    b.edit(|v| v.set_field(id, pass, secret("b-pass"), T0 + 2_000))
        .unwrap()
        .unwrap();
    b.save().unwrap();
    let user = fid(&a, id, "username");
    let expect_lww = |v: &SyncedVault| {
        let Some(f) = fields_of(v, id) else {
            return false;
        };
        f.len() == 2
            && f.iter().any(|(i, ..)| *i == user)
            && f.contains(&(pass, "password".into(), "b-pass".into()))
    };
    converge(&mut a, &mut b, id, expect_lww);

    // Sequential: A renames again, B merges it, then B edits the value.
    rename(&mut a, id, pass, "pin", T0 + 3_000);
    a.save().unwrap();
    assert!(wait_until(|| {
        b.poll();
        fields_of(&b, id).is_some_and(|f| f.iter().any(|(i, n, _)| *i == pass && n == "pin"))
    }));
    b.edit(|v| v.set_field(id, pass, secret("final"), T0 + 4_000))
        .unwrap()
        .unwrap();
    b.save().unwrap();
    let renamed_and_edited = |v: &SyncedVault| {
        let Some(f) = fields_of(v, id) else {
            return false;
        };
        f.len() == 2 && f.contains(&(pass, "pin".into(), "final".into()))
    };
    converge(&mut a, &mut b, id, renamed_and_edited);
}

/// 03 §5 `removed_fields`: A removes a field, B edits it strictly later without having seen the
/// removal; the edit survives on both and the marker is dropped. A then removes it again
/// (after B's edit): it is gone on both and stays gone.
#[test]
fn field_removal_vs_later_edit() {
    let (_dir, _path, mut a, mut b, id) = two_devices();
    let pass = fid(&a, id, "password");
    a.start_watching().unwrap();
    b.start_watching().unwrap();

    a.edit(|v| v.remove_field(id, pass, T0 + 1_000))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    b.edit(|v| v.set_field(id, pass, secret("b-edit"), T0 + 2_000))
        .unwrap()
        .unwrap();
    b.save().unwrap();
    let survived = |v: &SyncedVault| {
        field(v, id, pass).as_deref() == Some("b-edit")
            && v.vault()
                .unwrap()
                .get(id)
                .unwrap()
                .removed_fields
                .iter()
                .all(|t| t.id != pass)
    };
    converge(&mut a, &mut b, id, survived);

    a.edit(|v| v.remove_field(id, pass, T0 + 3_000))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let gone = |v: &SyncedVault| {
        let item = v.vault().unwrap().get(id).unwrap();
        item.field_by_id(pass).is_none()
            && item.removed_fields.iter().any(|t| t.id == pass)
            && item.field_by_id(fid(v, id, "username")).is_some()
    };
    converge(&mut a, &mut b, id, gone);
    // Stays gone: nothing re-adds it over a few more debounce windows.
    drain_for(&mut a, 3);
    drain_for(&mut b, 3);
    assert!(gone(&a) && gone(&b));
}

/// B's unsaved state (one extra item) written as a sibling package named `name`; A absorbs it.
fn absorb_sibling(name: &str) {
    let (dir, path, mut a, mut b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    let copy = dir.path().join(name);
    plant_package(&copy, &b.vault().unwrap().serialize());

    assert!(
        wait_until(|| {
            a.poll();
            ea.pump();
            ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
        }),
        "{name} not absorbed"
    );
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert!(!copy.exists());
    let moved = ea
        .seen
        .iter()
        .find_map(|e| match e {
            SyncEvent::ConflictAbsorbed { path, .. } => Some(path.clone()),
            _ => None,
        })
        .unwrap();
    // Merged, then deleted (2026-12-01): the event names where the copy was; nothing is kept.
    assert_eq!(moved, copy);
    assert!(fs::symlink_metadata(&copy).is_err());
    assert!(no_conflicts_kept(&dir.path().join("test.vault")));
    // The merged result is on disk.
    let disk = on_disk(&path).unlock(&pw()).unwrap();
    assert_eq!(disk.items().count(), 2);
    // No attachments, so nothing to wait for.
    drain_for(&mut a, 2);
    ea.pump();
    assert!(!ea.any(|e| matches!(e, SyncEvent::WaitingForBlobs { .. })));
}

#[test]
fn dropbox_conflicted_copy_is_absorbed() {
    absorb_sibling("test (Chris's conflicted copy 2026-10-29).vault");
}

#[test]
fn icloud_numbered_copy_is_absorbed() {
    absorb_sibling("test 2.vault");
}

#[test]
fn foreign_vault_sibling_is_left_alone() {
    let (dir, _path, mut a, _b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let other_dir = tempfile::tempdir().unwrap();
    let other_path = other_dir.path().join("other.vault");
    SyncedVault::create(
        &other_path,
        &pw(),
        KdfParams::for_tests(),
        DEV_B,
        Arc::new(NoopHooks),
    )
    .unwrap();
    let bytes = fs::read(other_path.join(VAULT_FILE_NAME)).unwrap();
    let planted = dir.path().join("other.vault");
    plant_package(&planted, &bytes);

    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::ForeignVault)
    }));
    assert_eq!(fs::read(planted.join(VAULT_FILE_NAME)).unwrap(), bytes);
    assert!(!ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })));
    assert_eq!(titles(&a), ["mail"]);
}

#[test]
fn corrupt_primary_is_reported_and_rewritten_on_save() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    plant(&path, b"definitely not a vault");

    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::CorruptOnDisk)
    }));
    assert_eq!(titles(&a), ["mail"]);
    assert!(a.is_dirty());
    a.save().unwrap();
    let disk = on_disk(&path).unlock(&pw()).unwrap();
    assert_eq!(disk.items().count(), 1);
}

#[test]
fn change_while_locked_is_seen_at_unlock() {
    let (_dir, _path, mut a, mut b, _id) = two_devices();
    a.start_watching().unwrap();
    let _ = a.lock();
    let mut ea = Events::new(&a);
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    b.save().unwrap();

    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::ChangedWhileLocked)
    }));
    a.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert!(!a.is_dirty());
}

#[test]
fn key_rotation_elsewhere_reports_rotation_and_reverify_merges() {
    let (_dir, path, mut a, mut b, _id) = two_devices();
    a.start_watching().unwrap();
    b.start_watching().unwrap();
    let mut ea = Events::new(&a);
    b.edit(|v| v.rotate_vault_key(&pw(), wall_ms()))
        .unwrap()
        .unwrap();
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    b.save().unwrap();
    let rotated = fs::read(&path).unwrap();

    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::KeyRotatedOnDisk)
    }));
    assert!(!ea.any(|e| *e == SyncEvent::KeyMismatch));
    // In-memory untouched, disk untouched, saving refused.
    assert_eq!(titles(&a), ["mail"]);
    a.edit(|v| v.insert(Item::new("from a", Uuid::nil(), T0), T0))
        .unwrap();
    assert!(matches!(a.save(), Err(SyncError::KeyMismatch)));
    assert_eq!(fs::read(&path).unwrap(), rotated);

    // Re-entering the password adopts the rotated vault and keeps A's unsaved item.
    a.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ["from a", "from b", "mail"]);
    assert!(a.is_dirty());
    a.save().unwrap();
    // B (holding the rotated key) can open what A wrote.
    assert!(wait_until(|| {
        b.poll();
        titles(&b) == ["from a", "from b", "mail"]
    }));
}

#[test]
fn conflict_seen_while_locked_is_absorbed_on_unlock() {
    let (dir, _path, mut a, mut b, _id) = two_devices();
    let _ = a.lock();
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    let copy = dir.path().join("test 2.vault");
    plant_package(&copy, &b.vault().unwrap().serialize());

    // Starting the watcher queues existing siblings; the locked poll defers them.
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    assert!(wait_until(|| a.poll() > 0));
    ea.pump();
    assert!(copy.exists());
    assert!(!ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })));

    a.unlock(&pw()).unwrap();
    ea.pump();
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert!(!copy.exists());
    assert_eq!(
        ea.count(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })),
        1
    );
}

/// Code review 2026-12-01: a candidate that is not a provider's conflict pattern (any other
/// `*.vault` sibling or `vault*.bin` with our vault id: a copy the user made) is merged but
/// kept, byte-identical; the same bytes are never merged or reported again (re-delivered,
/// rescanned after a watching restart, after lock + unlock); new bytes are merged and
/// reported once more.
fn generic_copy_is_merged_and_kept(per_file: bool) {
    let (dir, path, mut a, mut b, _id) = two_devices();
    let package = path.parent().unwrap().to_owned();
    let copy = if per_file {
        package.join("vault-before-import.bin")
    } else {
        dir.path().join("laptop export.vault")
    };
    let deliver = |bytes: &[u8]| {
        if per_file {
            plant(&copy, bytes)
        } else {
            plant_package(&copy, bytes)
        }
    };
    let file = if per_file {
        copy.clone()
    } else {
        copy.join(VAULT_FILE_NAME)
    };
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    let first = b.vault().unwrap().serialize();
    deliver(&first);
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let absorbed = |ea: &Events| {
        ea.seen
            .iter()
            .filter(|e| matches!(e, SyncEvent::ConflictAbsorbed { path, .. } if *path == copy))
            .count()
    };
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        absorbed(&ea) == 1
    }));
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert_eq!(fs::read(&file).unwrap(), first, "kept byte-identical");

    // Same bytes again, a watching restart (rescan), lock + unlock: silent.
    deliver(&first);
    drain_for(&mut a, 3);
    a.stop_watching();
    a.start_watching().unwrap();
    drain_for(&mut a, 3);
    let _ = a.lock();
    a.unlock(&pw()).unwrap();
    drain_for(&mut a, 3);
    ea.pump();
    assert_eq!(absorbed(&ea), 1, "{:?}", ea.seen);
    assert!(
        !ea.any(|e| matches!(e, SyncEvent::Error(_))),
        "{:?}",
        ea.seen
    );
    assert_eq!(fs::read(&file).unwrap(), first);

    // New bytes in the kept copy: merged and reported once more, still kept.
    b.edit(|v| v.insert(Item::new("later", Uuid::nil(), T0), T0))
        .unwrap();
    let second = b.vault().unwrap().serialize();
    deliver(&second);
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        absorbed(&ea) == 2
    }));
    assert_eq!(titles(&a), ["from b", "later", "mail"]);
    assert_eq!(fs::read(&file).unwrap(), second);
    assert!(!package.join("backups").exists());
}

#[test]
fn generic_sibling_package_is_merged_and_kept() {
    generic_copy_is_merged_and_kept(false);
}

#[test]
fn generic_per_file_copy_is_merged_and_kept() {
    generic_copy_is_merged_and_kept(true);
}

#[test]
fn newer_format_primary_is_reported_and_never_overwritten() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let mut newer = fs::read(&path).unwrap();
    newer[4..6].copy_from_slice(&0xFFFFu16.to_be_bytes());
    plant(&path, &newer);

    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::SaveBlocked(SaveBlocked::NewerVersion(0xFFFF)))
    }));
    assert_eq!(titles(&a), ["mail"]);
    assert!(
        !a.is_dirty(),
        "a newer file must not be scheduled for rewrite"
    );
    assert!(matches!(
        a.save(),
        Err(SyncError::SaveBlocked(SaveBlocked::NewerVersion(0xFFFF)))
    ));
    assert_eq!(fs::read(&path).unwrap(), newer);
}

#[test]
fn tampered_primary_keeps_in_memory_and_is_rewritten() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    a.edit(|v| v.insert(Item::new("second", Uuid::nil(), T0), T0))
        .unwrap();
    a.save().unwrap();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    // A damaged second record: the cached key authenticates the first, so this is reported
    // as tampering rather than a key mismatch.
    let mut file = VaultFile::parse(&fs::read(&path).unwrap()).unwrap();
    file.items[1].ct[0] ^= 0x01;
    plant(&path, &file.to_bytes());

    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::CorruptOnDisk)
    }));
    assert!(!ea.any(|e| *e == SyncEvent::KeyMismatch));
    assert_eq!(titles(&a), ["mail", "second"]);
    assert!(a.is_dirty());
    a.save().unwrap();
    let disk = on_disk(&path).unlock(&pw()).unwrap();
    assert_eq!(disk.items().count(), 2);
}

#[test]
fn key_mismatch_then_lock_preserves_a_clean_vault() {
    let (_dir, path, mut a, mut b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    b.edit(|v| v.rotate_vault_key(&pw(), wall_ms()))
        .unwrap()
        .unwrap();
    b.save().unwrap();
    let rotated = fs::read(&path).unwrap();
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::KeyRotatedOnDisk)
    }));
    assert!(!a.is_dirty());

    let _ = a.lock();
    ea.pump();
    let unsaved = a
        .backups()
        .unwrap()
        .into_iter()
        .find(|i| i.kind == BackupKind::Unsaved)
        .expect("unsaved snapshot on lock");
    assert!(ea.any(|e| *e == SyncEvent::BackupTaken(unsaved.path.clone())));
    let kept = LockedVault::parse(&fs::read(&unsaved.path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(kept.items().count(), 1);
    assert_eq!(fs::read(&path).unwrap(), rotated);
}

#[test]
fn foreign_sibling_is_reported_once_per_content() {
    let (dir, _path, mut a, _b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let foreign = |seed: u128| {
        vault_core::UnlockedVault::create(&pw(), KdfParams::for_tests(), Uuid::from_u128(seed))
            .serialize()
    };
    let planted = dir.path().join("other.vault");
    let first = foreign(1);
    plant_package(&planted, &first);
    let is_foreign = |e: &SyncEvent| *e == SyncEvent::ForeignVault;
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.count(is_foreign) == 1
    }));

    // Same bytes again (new package, new events): not reported again.
    plant_package(&planted, &first);
    let drained = drain_for(&mut a, 5);
    ea.pump();
    assert!(drained > 0, "rewrite produced no watcher signal");
    assert_eq!(ea.count(is_foreign), 1);

    // Different content: reported again.
    plant_package(&planted, &foreign(2));
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.count(is_foreign) == 2
    }));
}

#[test]
fn foreign_primary_then_clean_lock_preserves_our_state() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let foreign =
        vault_core::UnlockedVault::create(&pw(), KdfParams::for_tests(), DEV_B).serialize();
    plant(&path, &foreign);
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::ForeignVault)
    }));
    assert!(!a.is_dirty());

    // Clean, but our last saved state is no longer on disk: lock still preserves it.
    let _ = a.lock();
    ea.pump();
    let unsaved = a
        .backups()
        .unwrap()
        .into_iter()
        .find(|i| i.kind == BackupKind::Unsaved)
        .expect("unsaved snapshot on lock");
    assert!(ea.any(|e| *e == SyncEvent::BackupTaken(unsaved.path.clone())));
    let kept = LockedVault::parse(&fs::read(&unsaved.path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(kept.items().next().unwrap().title, "mail");
    assert_eq!(fs::read(&path).unwrap(), foreign);
}

#[test]
fn tampered_primary_then_lock_without_save_is_rewritten_after_unlock() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    a.edit(|v| v.insert(Item::new("second", Uuid::nil(), T0), T0))
        .unwrap();
    a.save().unwrap();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let mut file = VaultFile::parse(&fs::read(&path).unwrap()).unwrap();
    file.items[1].ct[0] ^= 0x01;
    let tampered = file.to_bytes();
    plant(&path, &tampered);
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::CorruptOnDisk)
    }));

    let _ = a.lock();
    a.unlock(&pw()).unwrap();
    assert!(a.is_dirty(), "rewrite was forgotten across lock");
    assert_eq!(titles(&a), ["mail", "second"]);
    // And once more across another lock without saving.
    let _ = a.lock();
    a.unlock(&pw()).unwrap();
    assert!(a.is_dirty());
    a.save().unwrap();
    assert_ne!(fs::read(&path).unwrap(), tampered);
    assert_eq!(on_disk(&path).unlock(&pw()).unwrap().items().count(), 2);
}

#[test]
fn restore_while_locked_absorbs_queued_conflicts() {
    let (dir, _path, mut a, mut b, _id) = two_devices();
    let snap = a.backups().unwrap()[0].path.clone();
    let _ = a.lock();
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    let copy = dir.path().join("test 2.vault");
    plant_package(&copy, &b.vault().unwrap().serialize());
    a.start_watching().unwrap();
    assert!(wait_until(|| a.poll() > 0));
    assert!(copy.exists(), "absorbed while locked");

    let mut ea = Events::new(&a);
    a.restore_from(&snap, &pw()).unwrap();
    ea.pump();
    assert!(ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })));
    assert!(!copy.exists());
    // Absorbed by the unlock, then restored over (2026-12-02): the backup lacks it, so it is
    // in Recently Deleted, not lost.
    assert!(!titles(&a).contains(&"from b".to_owned()));
    assert!(
        a.vault()
            .unwrap()
            .items_including_deleted()
            .any(|i| i.title == "from b" && i.is_trashed())
    );
}

/// Only `vault.bin` and sibling packages matter: writes under `attachments/` and `backups/`,
/// tmp files in the package, and a sibling `*.vault` that is a plain file (the old layout)
/// produce nothing; a blob only yields `AttachmentsChanged` (2026-12-02), never a merge.
#[test]
fn watcher_ignores_attachments_backups_and_non_package_siblings() {
    let (dir, path, mut a, mut b, _id) = two_devices();
    let package = path.parent().unwrap().to_owned();
    let attachments = package.join("attachments");
    fs::create_dir_all(&attachments).unwrap();
    // Saves no longer create the package's old `backups/`; it may still exist (2026-12-01).
    let backups = package.join("backups");
    fs::create_dir_all(&backups).unwrap();
    a.start_watching().unwrap();
    // Let anything from setup settle.
    drain_for(&mut a, 3);
    let mut ea = Events::new(&a);

    // A provider's conflicted copy of a blob is not a vault-file conflict.
    plant(
        &attachments.join("00000000000000000000000000000001 (Mac's conflicted copy).bin"),
        &b.vault().unwrap().serialize(),
    );
    plant(
        &attachments.join("vault 2.bin"),
        &b.vault().unwrap().serialize(),
    );
    plant(
        &backups.join("test-2020-01-01T00-00-00Z.vault.bin"),
        b"snap",
    );
    fs::create_dir(backups.join("conflict-2020-01-01T00-00-00Z-test 2.vault")).unwrap();
    plant(
        &backups.join("vault 2.bin"),
        &b.vault().unwrap().serialize(),
    );
    plant(
        &backups.join("conflict-2020-01-01T00-00-00Z-vault 2.vault.bin"),
        &b.vault().unwrap().serialize(),
    );
    fs::write(package.join(".vault.bin.tmp-0011aabb"), b"tmp").unwrap();
    assert_eq!(
        drain_for(&mut a, 5),
        0,
        "events inside the package were not ignored"
    );
    // A blob of ours: told to the app, nothing else (no merge, no save).
    plant(
        &attachments.join("00000000000000000000000000000001.bin"),
        b"blob",
    );
    // Not counted as work: nothing re-read `vault.bin`.
    assert_eq!(drain_for(&mut a, 5), 0);
    ea.pump();
    assert!(
        ea.seen
            .iter()
            .all(|e| matches!(e, SyncEvent::AttachmentsChanged)),
        "{:?}",
        ea.seen
    );
    assert!(ea.any(|e| matches!(e, SyncEvent::AttachmentsChanged)));
    assert!(!a.is_dirty());
    ea.seen.clear();

    // A sibling `.vault` file is a candidate name but not a package: never absorbed.
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    let file_copy = dir.path().join("test 2.vault");
    plant(&file_copy, &b.vault().unwrap().serialize());
    assert!(drain_for(&mut a, 5) > 0, "sibling produced no signal");
    ea.pump();
    assert!(file_copy.is_file());
    assert!(!ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. } | SyncEvent::Merged(_))));
    assert_eq!(titles(&a), ["mail"]);

    // Positive control: the primary itself is still watched.
    plant(&path, &b.vault().unwrap().serialize());
    assert!(wait_until(|| {
        a.poll();
        titles(&a) == ["from b", "mail"]
    }));
}

/// A provider may create the package directory before `vault.bin` arrives inside it: the
/// arrival is its own event, and the package is absorbed then.
#[test]
fn conflict_package_whose_vault_file_arrives_late_is_absorbed() {
    let (dir, _path, mut a, mut b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let copy = dir.path().join("test 2.vault");
    fs::create_dir(&copy).unwrap();
    assert!(wait_until(|| a.poll() > 0));
    drain_for(&mut a, 2);
    assert!(copy.exists());

    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    plant(&copy.join(VAULT_FILE_NAME), &b.vault().unwrap().serialize());
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
    }));
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert!(!copy.exists());
}

/// B's unsaved state (one extra item) written as a per-file conflicted copy of `vault.bin`
/// named `name` inside the package (Dropbox, Google Drive, Syncthing); A absorbs it.
fn absorb_inner_file(name: &str) {
    let (_dir, path, mut a, mut b, _id) = two_devices();
    let package = path.parent().unwrap().to_owned();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    let copy = package.join(name);
    plant(&copy, &b.vault().unwrap().serialize());

    assert!(
        wait_until(|| {
            a.poll();
            ea.pump();
            ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
        }),
        "{name} not absorbed"
    );
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert!(!copy.exists());
    let moved = ea
        .seen
        .iter()
        .find_map(|e| match e {
            SyncEvent::ConflictAbsorbed { path, .. } => Some(path.clone()),
            _ => None,
        })
        .unwrap();
    // Merged, then deleted (2026-12-01): the event names where the copy was.
    assert_eq!(moved, copy);
    assert!(no_conflicts_kept(&package));
    assert_eq!(on_disk(&path).unlock(&pw()).unwrap().items().count(), 2);
}

#[test]
fn dropbox_per_file_conflicted_copy_is_absorbed() {
    absorb_inner_file("vault (Chris's conflicted copy 2026-10-30).bin");
}

#[test]
fn numbered_per_file_copy_is_absorbed() {
    absorb_inner_file("vault 2.bin");
}

/// Shapes of a conflicted copy for [`absorbed_report`].
#[derive(Clone, Copy, Debug)]
enum Shape {
    PerFile,
    Package,
}

/// What B's copy holds relative to A when A absorbs it.
#[derive(Clone, Copy)]
enum Held {
    /// B's state untouched: the same items as A.
    Identical,
    /// B's state, while A has added an item since: everything in the copy is already in A.
    Contained,
    /// B's state plus an item A lacks.
    NewEdit,
    /// B's state after a password change: only the header (slots, KDF) is newer.
    HeaderOnly,
}

/// A absorbs a conflicted copy of B's state in `shape`; returns the merge report that
/// `ConflictAbsorbed` carried (owner decision 2026-11-30: no toast when unchanged).
fn absorbed_report(shape: Shape, copy: Held) -> vault_core::MergeReport {
    let (dir, path, mut a, mut b, _id) = two_devices();
    match copy {
        Held::Identical => {}
        Held::Contained => {
            a.edit(|v| v.insert(Item::new("only a", Uuid::nil(), T0), T0))
                .unwrap();
            a.save().unwrap();
        }
        Held::NewEdit => {
            b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
                .unwrap();
        }
        Held::HeaderOnly => {
            b.edit(|v| {
                v.change_password(&pw(), &secret("new pw"), KdfParams::for_tests(), wall_ms())
            })
            .unwrap()
            .unwrap();
        }
    }
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let bytes = b.vault().unwrap().serialize();
    let planted = match shape {
        Shape::PerFile => {
            let p = path.parent().unwrap().join("vault 2.bin");
            plant(&p, &bytes);
            p
        }
        Shape::Package => {
            let p = dir.path().join("test 2.vault");
            plant_package(&p, &bytes);
            p
        }
    };
    let found = |ea: &Events| {
        ea.seen.iter().find_map(|e| match e {
            SyncEvent::ConflictAbsorbed { report, .. } => Some(*report),
            _ => None,
        })
    };
    assert!(
        wait_until(|| {
            a.poll();
            ea.pump();
            found(&ea).is_some()
        }),
        "copy not absorbed"
    );
    assert!(!planted.exists(), "copy deleted even when nothing changed");
    assert!(no_conflicts_kept(path.parent().unwrap()));
    found(&ea).unwrap()
}

#[test]
fn absorbed_identical_copy_reports_unchanged() {
    for shape in [Shape::PerFile, Shape::Package] {
        let report = absorbed_report(shape, Held::Identical);
        assert!(!report.changed(), "{report:?}");
    }
}

#[test]
fn absorbed_copy_already_contained_reports_unchanged() {
    for shape in [Shape::PerFile, Shape::Package] {
        let report = absorbed_report(shape, Held::Contained);
        assert!(!report.changed(), "{report:?}");
    }
}

#[test]
fn absorbed_copy_with_new_edit_reports_changed() {
    for shape in [Shape::PerFile, Shape::Package] {
        let report = absorbed_report(shape, Held::NewEdit);
        assert!(report.changed(), "{report:?}");
        assert_eq!(report.added, 1, "{report:?}");
    }
}

#[test]
fn absorbed_copy_with_header_only_change_reports_changed() {
    for shape in [Shape::PerFile, Shape::Package] {
        let report = absorbed_report(shape, Held::HeaderOnly);
        assert!(report.header_updated, "{report:?}");
        assert_eq!(report.added + report.updated + report.deleted, 0);
        assert!(report.changed(), "{report:?}");
    }
}

/// Which step fails on the first attempt in [`absorbed_after_failure`].
#[derive(Clone, Copy, Debug)]
enum Fail {
    /// The save after the merge (the package directory is read-only).
    Save,
    /// Deleting the merged conflicted package (its directory is read-only). A per-file
    /// copy's delete cannot fail without its save failing too (same directory).
    Delete,
}

/// A absorbs a copy of B holding a new item, but the first attempt fails at `fail`; the copy
/// stays. Once the failure is gone and the copy is delivered again (same bytes), the retry
/// merges nothing new, and its `ConflictAbsorbed` must still report the first attempt's change.
fn absorbed_after_failure(shape: Shape, fail: Fail) {
    use std::os::unix::fs::PermissionsExt;
    let (dir, path, mut a, mut b, _id) = two_devices();
    let package = path.parent().unwrap().to_owned();
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    let bytes = b.vault().unwrap().serialize();
    let planted = match shape {
        Shape::PerFile => package.join("vault 2.bin"),
        Shape::Package => dir.path().join("test 2.vault"),
    };
    let deliver = || match shape {
        Shape::PerFile => plant(&planted, &bytes),
        Shape::Package => plant_package(&planted, &bytes),
    };
    // A per-file copy is planted before the package goes read-only.
    deliver();
    let locked_dir = match fail {
        Fail::Save => &package,
        Fail::Delete => &planted,
    };
    fs::set_permissions(locked_dir, fs::Permissions::from_mode(0o500)).unwrap();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let failed = wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| matches!(e, SyncEvent::Error(_)))
    });
    fs::set_permissions(locked_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(failed, "{shape:?}/{fail:?}: no error; {:?}", ea.seen);
    assert!(planted.exists());
    assert!(!ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })));
    assert_eq!(titles(&a), ["from b", "mail"], "merged in memory");

    deliver();
    let found = |ea: &Events| {
        ea.seen.iter().find_map(|e| match e {
            SyncEvent::ConflictAbsorbed { report, .. } => Some(*report),
            _ => None,
        })
    };
    assert!(
        wait_until(|| {
            a.poll();
            ea.pump();
            found(&ea).is_some()
        }),
        "{shape:?}/{fail:?}: not absorbed on retry; {:?}",
        ea.seen
    );
    let report = found(&ea).unwrap();
    assert!(report.changed(), "{shape:?}/{fail:?}: {report:?}");
    assert_eq!(report.added, 1, "{report:?}");
    assert!(!planted.exists());
    assert_eq!(on_disk(&path).unlock(&pw()).unwrap().items().count(), 2);
}

#[test]
fn save_failure_then_retry_reports_the_change() {
    absorbed_after_failure(Shape::PerFile, Fail::Save);
    absorbed_after_failure(Shape::Package, Fail::Save);
}

#[test]
fn delete_failure_then_retry_reports_the_change() {
    absorbed_after_failure(Shape::Package, Fail::Delete);
}

#[test]
fn per_file_copy_seen_while_locked_is_absorbed_on_unlock() {
    let (_dir, path, mut a, mut b, _id) = two_devices();
    let _ = a.lock();
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    let copy = path.parent().unwrap().join("vault 2.bin");
    plant(&copy, &b.vault().unwrap().serialize());
    // Existing per-file copies are queued by the start-up scan.
    a.start_watching().unwrap();
    assert!(wait_until(|| a.poll() > 0));
    assert!(copy.exists());
    a.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert!(!copy.exists());
}

/// Opening through a symlink resolves it: the watcher observes the real parent directory.
#[test]
fn symlinked_package_is_resolved_and_watched() {
    let (_dir, path, _a, mut b, _id) = two_devices();
    let real = path.parent().unwrap().to_owned();
    let links = tempfile::tempdir().unwrap();
    let link = links.path().join("link.vault");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let mut c = SyncedVault::open(&link, Uuid::from_u128(0xC), Arc::new(NoopHooks)).unwrap();
    assert_eq!(c.path(), fs::canonicalize(&real).unwrap());
    c.unlock(&pw()).unwrap();
    c.start_watching().unwrap();
    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    b.save().unwrap();
    assert!(wait_until(|| {
        c.poll();
        titles(&c) == ["from b", "mail"]
    }));
}

/// Another device changed the password and then rotated the key: the password slots were
/// replaced (new ids, new KDF salt), so this is reported as `KeyMismatch`, not as a rotation.
/// The new password re-opens and merges.
#[test]
fn password_change_with_rotation_elsewhere_reports_key_mismatch() {
    let (_dir, path, mut a, mut b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let new_pw = secret("a brand new password");
    b.edit(|v| {
        v.change_password(&pw(), &new_pw, KdfParams::for_tests(), wall_ms())
            .unwrap();
        v.rotate_vault_key(&new_pw, wall_ms()).unwrap();
        v.insert(Item::new("from b", Uuid::nil(), T0), T0)
    })
    .unwrap();
    b.save().unwrap();
    let written = fs::read(&path).unwrap();

    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::KeyMismatch)
    }));
    assert!(!ea.any(|e| *e == SyncEvent::KeyRotatedOnDisk));
    assert!(matches!(a.save(), Err(SyncError::KeyMismatch)));
    assert_eq!(fs::read(&path).unwrap(), written);
    assert!(a.unlock(&pw()).is_err());
    a.unlock(&new_pw).unwrap();
    assert_eq!(titles(&a), ["from b", "mail"]);
}

/// A tampered first item record with unchanged slots: the cached key still opens the
/// manifest, so it is tampering like any later record (`CorruptOnDisk`), never a key event.
#[test]
fn tampered_first_record_is_corruption_not_a_key_event() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let mut file = VaultFile::parse(&fs::read(&path).unwrap()).unwrap();
    file.items[0].ct[0] ^= 0x01;
    plant(&path, &file.to_bytes());

    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::CorruptOnDisk)
    }));
    assert!(!ea.any(|e| matches!(e, SyncEvent::KeyMismatch | SyncEvent::KeyRotatedOnDisk)));
    assert_eq!(titles(&a), ["mail"]);
    assert!(a.is_dirty());
    a.save().unwrap();
    assert_eq!(on_disk(&path).unlock(&pw()).unwrap().items().count(), 1);
}

/// A flipped nonce in our password slot on disk. The header is bound into the manifest digest
/// (core stamps every vault at creation), so opening the file with the cached key fails as
/// tampering: `CorruptOnDisk`, never a key event, the in-memory vault is kept and nothing is
/// adopted. The vault is marked dirty, and the next save writes our intact slots back so the
/// password opens the file again.
#[test]
fn flipped_slot_nonce_is_detected_as_tamper() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let mut file = VaultFile::parse(&fs::read(&path).unwrap()).unwrap();
    match &mut file.header.slots[0] {
        vault_core::Slot::Key(k) => k.nonce[0] ^= 0x01,
        vault_core::Slot::Opaque(_) => unreachable!("create makes a password slot"),
    }
    let tampered = file.to_bytes();
    plant(&path, &tampered);

    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| *e == SyncEvent::CorruptOnDisk)
    }));
    assert!(!ea.any(|e| matches!(
        e,
        SyncEvent::KeyMismatch | SyncEvent::KeyRotatedOnDisk | SyncEvent::Merged(_)
    )));
    // In-memory kept, nothing adopted, disk untouched until the rewrite.
    assert_eq!(titles(&a), ["mail"]);
    assert!(a.is_dirty());
    assert_eq!(fs::read(&path).unwrap(), tampered);

    // The next save repairs the file: the password opens it again.
    a.edit(|v| v.insert(Item::new("from a", Uuid::nil(), T0), T0))
        .unwrap();
    a.save().unwrap();
    let disk = LockedVault::parse(&fs::read(&path).unwrap())
        .unwrap()
        .unlock(&pw())
        .unwrap();
    assert_eq!(disk.items().count(), 2);
    let _ = a.lock();
    a.unlock(&pw()).unwrap();
    assert_eq!(titles(&a), ["from a", "mail"]);
}

/// `Ärzte` with Ä precomposed (NFC, as the app writes it) and decomposed (NFD, as some
/// providers deliver names).
const NFC_NAME: &str = "\u{c4}rzte.vault";
const NFD_STEM: &str = "A\u{308}rzte";

/// A creates `Ärzte.vault` (NFC) with one item; B opens the same package through the NFD
/// spelling of its path (a provider-delivered path), so every event B's watcher sees names
/// the package in a different form than B was given.
///
/// On APFS these end-to-end tests also pass without NFC matching (`canonicalize` and FSEvents
/// both return the stored form); the discriminating checks are the classifier unit tests in
/// `src/watch.rs`, which feed NFD event paths directly. These guard the whole pipeline.
fn nfc_package_opened_as_nfd() -> (TempDir, PathBuf, SyncedVault, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let package = dir.path().join(NFC_NAME);
    let mut a = SyncedVault::create(
        &package,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    a.set_backups_dir(Some(dir.path().join("local-a")));
    a.edit(|v| v.insert(Item::new("mail", Uuid::nil(), T0), T0))
        .unwrap();
    a.save().unwrap();
    let nfd = dir.path().join(format!("{NFD_STEM}.vault"));
    let mut b = SyncedVault::open(&nfd, DEV_B, Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    (dir, package, a, b)
}

/// Writes to the NFC-named package reach B (opened via NFD) as primary changes: merged, and
/// B's own package is never mistaken for a conflicted sibling (which would move it away).
#[test]
fn package_named_in_another_normalisation_form_is_still_primary() {
    let (dir, package, mut a, mut b) = nfc_package_opened_as_nfd();
    b.start_watching().unwrap();
    let mut eb = Events::new(&b);
    a.edit(|v| v.insert(Item::new("from a", Uuid::nil(), T0), T0))
        .unwrap();
    a.save().unwrap();
    assert!(wait_until(|| {
        b.poll();
        titles(&b) == ["from a", "mail"]
    }));
    drain_for(&mut b, 2);
    eb.pump();
    assert!(eb.any(merged));
    assert!(
        !eb.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })),
        "{:?}",
        eb.seen
    );
    assert!(package.join(VAULT_FILE_NAME).is_file());
    // Nothing was renamed on disk: the package keeps its NFC name.
    let names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| !n.starts_with("local-"))
        .collect();
    assert_eq!(names, [NFC_NAME]);
}

/// A numbered sibling whose name arrives in NFD next to the NFC package is absorbed; an
/// unrelated vault whose name differs by more than normalisation is left alone.
#[test]
fn sibling_in_another_normalisation_form_is_absorbed() {
    let (dir, package, mut a, mut b) = nfc_package_opened_as_nfd();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);

    // Another vault, named `Arzte 2.vault`: a candidate only by the generic rule, rejected
    // by its vault id.
    let other_pkg = dir.path().join(".other.vault");
    let other = SyncedVault::create(
        &other_pkg,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    drop(other);
    let unrelated = dir.path().join("Arzte 2.vault");
    fs::rename(&other_pkg, &unrelated).unwrap();

    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    let copy = dir.path().join(format!("{NFD_STEM} 2.vault"));
    plant_package(&copy, &b.vault().unwrap().serialize());
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
    }));
    assert_eq!(titles(&a), ["from b", "mail"]);
    assert!(!copy.exists());
    assert!(no_conflicts_kept(&package));
    drain_for(&mut a, 2);
    ea.pump();
    assert!(
        unrelated.join(VAULT_FILE_NAME).is_file(),
        "unrelated vault moved"
    );
    assert_eq!(
        ea.count(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })),
        1
    );
}

/// Review [11]: 300 conflicted copies beside the vault. At most 256 are queued at once, one
/// poll absorbs at most 8, the overflow is only logged (never an event: 03 §2 "Watcher
/// bounds"), and every copy is eventually absorbed by paging through them.
#[test]
fn many_candidates_are_capped_and_absorbed_in_batches() {
    const COPIES: usize = 300;
    let (dir, path, mut a, _b, _id) = two_devices();
    let bytes = fs::read(&path).unwrap();
    for i in 0..COPIES {
        plant_package(&dir.path().join(format!("test {}.vault", i + 2)), &bytes);
    }
    a.start_watching().unwrap();
    assert_eq!(a.pending_candidates_for_tests(), 256);
    let mut ea = Events::new(&a);
    let absorbed = |ea: &Events| ea.count(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }));
    let is_error = |e: &SyncEvent| matches!(e, SyncEvent::Error(_));

    a.poll();
    ea.pump();
    assert_eq!(ea.count(is_error), 0, "{:?}", ea.seen);
    assert!(absorbed(&ea) <= 8, "first poll absorbed {}", absorbed(&ea));
    assert!(a.pending_candidates_for_tests() <= 256);

    let start = Instant::now();
    let mut polls = 1;
    while absorbed(&ea) < COPIES {
        assert!(
            start.elapsed() < Duration::from_secs(120),
            "absorbed {}",
            absorbed(&ea)
        );
        let before = absorbed(&ea);
        a.poll();
        polls += 1;
        ea.pump();
        assert!(
            absorbed(&ea) - before <= 8,
            "one poll absorbed {}",
            absorbed(&ea) - before
        );
        assert!(a.pending_candidates_for_tests() <= 256);
    }
    assert!(polls >= COPIES / 8, "only {polls} polls");
    for i in 0..COPIES {
        assert!(!dir.path().join(format!("test {}.vault", i + 2)).exists());
    }
    assert!(no_conflicts_kept(&dir.path().join("test.vault")));
    assert_eq!(ea.count(is_error), 0, "{:?}", ea.seen);
}

/// Review [11]: signals lost to a full channel are recovered by the rescan the overflow flag
/// forces: a conflicted copy and a peer's write to the primary are both picked up by the
/// next single poll.
#[test]
fn channel_overflow_forces_a_rescan() {
    let (dir, _path, mut a, mut b, _id) = two_devices();
    a.start_watching().unwrap();
    drain_for(&mut a, 2);
    let mut ea = Events::new(&a);

    b.edit(|v| v.insert(Item::new("from b's copy", Uuid::nil(), T0), T0))
        .unwrap();
    let copy = dir.path().join("test 2.vault");
    plant_package(&copy, &b.vault().unwrap().serialize());
    b.edit(|v| v.insert(Item::new("from b's save", Uuid::nil(), T0), T0))
        .unwrap();
    b.save().unwrap();
    // Let their events reach the channel, then lose them.
    thread::sleep(DEBOUNCE * 3);
    a.simulate_signal_overflow_for_tests();
    assert_eq!(a.pending_candidates_for_tests(), 0);

    assert!(a.poll() > 0);
    ea.pump();
    assert!(!copy.exists(), "rescan did not absorb the copy");
    assert!(ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })));
    assert_eq!(titles(&a), ["from b's copy", "from b's save", "mail"]);
}

const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The app's 30-day sweep as a before-write hook, counting its calls.
fn sweep_hook(calls: &Arc<AtomicUsize>) -> Option<BeforeWrite> {
    let calls = Arc::clone(calls);
    Some(Box::new(move |v: &mut UnlockedVault| {
        calls.fetch_add(1, Ordering::SeqCst);
        let now = wall_ms();
        v.expire_deleted(now - 30 * DAY_MS, now) > 0
    }))
}

/// A trashed item with content, deleted at `T0` (long past 30 days), in `v`.
fn insert_expired(v: &mut SyncedVault) -> Uuid {
    v.edit(|v| {
        let mut item = Item::new("old", Uuid::nil(), T0);
        item.fields.push(Field::new(
            "password",
            FieldKind::Password,
            secret("pw"),
            T0,
        ));
        let id = v.insert(item, T0);
        v.delete(id, T0 + 1).unwrap();
        id
    })
    .unwrap()
}

fn has_content(v: &UnlockedVault, id: Uuid) -> bool {
    v.get(id).unwrap().has_content()
}

/// Bug hunt 2026-11-06: an expired tombstone a peer's file brings back is stripped by the
/// before-write hook in the merge write-back, before it reaches disk.
#[test]
fn before_write_hook_strips_expired_tombstone_in_merge_write_back() {
    let (_dir, path, mut a, mut b, _id) = two_devices();
    let calls = Arc::new(AtomicUsize::new(0));
    a.set_before_write(sweep_hook(&calls));
    a.start_watching().unwrap();
    drain_for(&mut a, 2);
    let mut ea = Events::new(&a);
    let old = insert_expired(&mut b);
    plant(&path, &b.vault().unwrap().serialize());

    assert!(
        wait_until(|| {
            a.poll();
            calls.load(Ordering::SeqCst) > 0
        }),
        "no write-back"
    );
    ea.pump();
    assert!(ea.any(merged), "{:?}", ea.seen);
    assert!(!has_content(a.vault().unwrap(), old));
    let disk = on_disk(&path).unlock(&pw()).unwrap();
    assert!(!has_content(&disk, old), "expired content reached disk");
    assert!(!a.is_dirty());

    // The write-back is stable: no second write, no further hook call.
    let fingerprint = a.last_written();
    drain_for(&mut a, 3);
    assert_eq!(a.last_written(), fingerprint);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// A peer's write that brings nothing new is read and merged, never written back: the hook
/// does not run.
#[test]
fn before_write_hook_not_called_on_read_only_poll() {
    let (_dir, path, mut a, b, _id) = two_devices();
    let calls = Arc::new(AtomicUsize::new(0));
    a.set_before_write(sweep_hook(&calls));
    a.start_watching().unwrap();
    drain_for(&mut a, 2);
    let mut ea = Events::new(&a);
    let bytes = b.vault().unwrap().serialize();
    plant(&path, &bytes);
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(merged)
    }));
    drain_for(&mut a, 2);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(&path).unwrap(), bytes, "nothing to write back");
    // A clean save writes nothing and does not run the hook either.
    a.save().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert_eq!(fs::read(&path).unwrap(), bytes);
}

/// The Unsaved backup `lock` writes from the live vault goes through the hook too.
#[test]
fn before_write_hook_runs_before_unsaved_backup() {
    let (_dir, _path, mut a, _b, _id) = two_devices();
    let calls = Arc::new(AtomicUsize::new(0));
    a.set_before_write(sweep_hook(&calls));
    let old = insert_expired(&mut a);
    let LockOutcome::Snapshotted(backup) = a.lock() else {
        panic!("dirty lock must snapshot");
    };
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    let copy = on_disk(&backup).unlock(&pw()).unwrap();
    assert!(!has_content(&copy, old));
}

/// Nothing is written, so the hook never runs: a clean `lock`, then `save` while locked.
#[test]
fn before_write_hook_not_called_on_clean_lock_or_locked_save() {
    let (_dir, _path, mut a, _b, _id) = two_devices();
    let calls = Arc::new(AtomicUsize::new(0));
    a.set_before_write(sweep_hook(&calls));
    assert!(matches!(a.lock(), LockOutcome::Clean));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    assert!(matches!(a.save(), Err(SyncError::Locked)));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

/// `bytes` with the big-endian u16 format version after the 4-byte magic set to `v` (01 §1).
fn with_version(bytes: &[u8], v: u16) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[4..6].copy_from_slice(&v.to_be_bytes());
    b
}

/// Write `bytes` at `dst` like [`plant`], with the file's mtime set to `mtime` before the
/// rename, so the watcher never sees another mtime.
fn plant_with_mtime(dst: &Path, bytes: &[u8], mtime: std::time::SystemTime) {
    let tmp = dst.with_file_name(".planting.tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::File::options()
        .write(true)
        .open(&tmp)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
    fs::rename(&tmp, dst).unwrap();
}

/// Deterministic noise (xorshift), so no dev-dependency is needed for "random bytes".
fn noise(len: usize) -> Vec<u8> {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

/// An [`SyncEvent::UnreadableConflict`] for a candidate named `name` (the path may come back
/// canonicalised, so only the name is compared).
fn unreadable(name: &str) -> impl Fn(&SyncEvent) -> bool + '_ {
    move |e| {
        matches!(e, SyncEvent::UnreadableConflict(p)
            if p.file_name().and_then(|n| n.to_str()) == Some(name))
    }
}

/// A per-file candidate `vault 2.bin` holding `bytes` (made from our `vault.bin`) is reported
/// once as unreadable, left in place byte for byte, and not reported again when it fires
/// another watcher event with the same content.
fn unreadable_inner_copy_is_reported_once(make: impl FnOnce(&[u8]) -> Vec<u8>) {
    let (_dir, path, mut a, _b, _id) = two_devices();
    let package = path.parent().unwrap().to_owned();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let bytes = make(&fs::read(&path).unwrap());
    let copy = package.join("vault 2.bin");
    plant(&copy, &bytes);

    let is_unreadable = unreadable("vault 2.bin");
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.count(&is_unreadable) == 1
    }));
    // Same bytes again (new inode and mtime): a new event, but nothing new to report.
    plant(&copy, &bytes);
    let drained = drain_for(&mut a, 5);
    ea.pump();
    assert!(drained > 0, "rewrite produced no watcher signal");
    assert_eq!(ea.count(&is_unreadable), 1, "{:?}", ea.seen);
    assert_eq!(fs::read(&copy).unwrap(), bytes, "candidate was touched");
    assert!(!ea.any(|e| matches!(
        e,
        SyncEvent::ConflictAbsorbed { .. } | SyncEvent::Error(_) | SyncEvent::ForeignVault
    )));
    assert_eq!(titles(&a), ["mail"]);
}

#[test]
fn random_bytes_per_file_copy_is_reported_unreadable_once() {
    unreadable_inner_copy_is_reported_once(|_| noise(4096));
}

#[test]
fn truncated_per_file_copy_is_reported_unreadable_once() {
    unreadable_inner_copy_is_reported_once(|valid| valid[..valid.len() / 2].to_vec());
}

/// A copy written by a newer format version (or carrying version 0, which is damage) is not
/// ours to open: reported like any other unreadable copy, never merged or moved.
#[test]
fn newer_version_per_file_copy_is_reported_unreadable_once() {
    unreadable_inner_copy_is_reported_once(|valid| {
        with_version(valid, vault_core::FORMAT_VERSION + 1)
    });
}

#[test]
fn version_zero_per_file_copy_is_reported_unreadable_once() {
    unreadable_inner_copy_is_reported_once(|valid| with_version(valid, 0));
}

/// The once-only bookkeeping resets on `lock` (the candidate is re-checked at the next unlock
/// without any new watcher event) and on `stop_watching` / `start_watching`.
#[test]
fn unreadable_copy_is_reported_again_after_lock_or_restart() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    let copy = path.parent().unwrap().join("vault 2.bin");
    plant(&copy, &noise(512));
    let mut ea = Events::new(&a);
    let is_unreadable = unreadable("vault 2.bin");
    // The start-up scan queues the existing copy.
    a.start_watching().unwrap();
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.count(&is_unreadable) == 1
    }));
    drain_for(&mut a, 3);
    ea.pump();
    assert_eq!(ea.count(&is_unreadable), 1);

    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.unlock(&pw()).unwrap();
    ea.pump();
    assert_eq!(ea.count(&is_unreadable), 2, "{:?}", ea.seen);
    drain_for(&mut a, 3);
    ea.pump();
    assert_eq!(ea.count(&is_unreadable), 2);

    a.stop_watching();
    a.start_watching().unwrap();
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.count(&is_unreadable) == 3
    }));
    drain_for(&mut a, 3);
    ea.pump();
    assert_eq!(ea.count(&is_unreadable), 3);
    assert!(copy.exists());
}

/// A whole-package sibling whose `vault.bin` (made from our `vault.bin`) does not open gets
/// the same once-only report; the package stays where it is.
fn unreadable_sibling_package_is_reported_once(make: impl FnOnce(&[u8]) -> Vec<u8>) {
    let (dir, path, mut a, _b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let bytes = make(&fs::read(&path).unwrap());
    let copy = dir.path().join("test 2.vault");
    plant_package(&copy, &bytes);

    let is_unreadable = unreadable("test 2.vault");
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.count(&is_unreadable) == 1
    }));
    plant_package(&copy, &bytes);
    let drained = drain_for(&mut a, 5);
    ea.pump();
    assert!(drained > 0, "rewrite produced no watcher signal");
    assert_eq!(ea.count(&is_unreadable), 1, "{:?}", ea.seen);
    assert_eq!(fs::read(copy.join(VAULT_FILE_NAME)).unwrap(), bytes);
    assert!(!ea.any(|e| matches!(
        e,
        SyncEvent::ConflictAbsorbed { .. } | SyncEvent::Error(_) | SyncEvent::ForeignVault
    )));
    assert_eq!(titles(&a), ["mail"]);
}

#[test]
fn random_bytes_sibling_package_is_reported_unreadable_once() {
    unreadable_sibling_package_is_reported_once(|_| noise(2048));
}

#[test]
fn truncated_sibling_package_is_reported_unreadable_once() {
    unreadable_sibling_package_is_reported_once(|valid| valid[..valid.len() / 2].to_vec());
}

#[test]
fn newer_version_sibling_package_is_reported_unreadable_once() {
    unreadable_sibling_package_is_reported_once(|valid| {
        with_version(valid, vault_core::FORMAT_VERSION + 1)
    });
}

/// Plant `bytes` at `copy` and wait until `name` has been reported `n` times in total.
fn plant_until_reported(a: &mut SyncedVault, ea: &mut Events, copy: &Path, bytes: &[u8], n: usize) {
    let name = copy.file_name().unwrap().to_str().unwrap().to_owned();
    plant(copy, bytes);
    assert!(
        wait_until(|| {
            a.poll();
            ea.pump();
            ea.count(unreadable(&name)) == n
        }),
        "{:?}",
        ea.seen
    );
}

/// After an unreadable copy is replaced by a readable one (absorbed), a damaged copy under
/// the same name is reported again.
#[test]
fn unreadable_copy_is_reported_again_after_it_became_readable() {
    let (_dir, path, mut a, mut b, _id) = two_devices();
    let copy = path.parent().unwrap().join("vault 2.bin");
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    plant_until_reported(&mut a, &mut ea, &copy, &noise(512), 1);

    b.edit(|v| v.insert(Item::new("from b", Uuid::nil(), T0), T0))
        .unwrap();
    plant(&copy, &b.vault().unwrap().serialize());
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. }))
    }));
    assert!(!copy.exists());
    assert_eq!(titles(&a), ["from b", "mail"]);

    plant_until_reported(&mut a, &mut ea, &copy, &noise(256), 2);
    assert!(copy.exists());
}

/// After an unreadable copy disappears, a damaged copy under the same name is reported again.
#[test]
fn unreadable_copy_is_reported_again_after_it_disappeared() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    let copy = path.parent().unwrap().join("vault 2.bin");
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    plant_until_reported(&mut a, &mut ea, &copy, &noise(512), 1);

    fs::remove_file(&copy).unwrap();
    assert!(
        drain_for(&mut a, 5) > 0,
        "removal produced no watcher signal"
    );
    ea.pump();
    assert_eq!(ea.count(unreadable("vault 2.bin")), 1);

    plant_until_reported(&mut a, &mut ea, &copy, &noise(512), 2);
}

/// A sibling package whose damaged `vault.bin` is removed (the directory stays) and then
/// arrives damaged again is reported again.
#[test]
fn sibling_package_reported_again_after_its_vault_file_disappeared() {
    let (dir, _path, mut a, _b, _id) = two_devices();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let copy = dir.path().join("test 2.vault");
    let is_unreadable = unreadable("test 2.vault");
    plant_package(&copy, &noise(512));
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.count(&is_unreadable) == 1
    }));

    fs::remove_file(copy.join(VAULT_FILE_NAME)).unwrap();
    assert!(
        drain_for(&mut a, 5) > 0,
        "removal produced no watcher signal"
    );
    ea.pump();
    assert_eq!(ea.count(&is_unreadable), 1);
    assert!(copy.is_dir());

    plant(&copy.join(VAULT_FILE_NAME), &noise(512));
    assert!(
        wait_until(|| {
            a.poll();
            ea.pump();
            ea.count(&is_unreadable) == 2
        }),
        "{:?}",
        ea.seen
    );
}

/// An unreadable copy replaced by other unreadable bytes of the same length and the same
/// mtime (a replacement within one timestamp tick) is reported again exactly once;
/// re-delivering those bytes under a new mtime stays silent.
#[test]
fn unreadable_copy_replaced_by_other_bytes_is_reported_again_once() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    let copy = path.parent().unwrap().join("vault 2.bin");
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let first = noise(512);
    plant_until_reported(&mut a, &mut ea, &copy, &first, 1);

    let mut second = first.clone();
    second.reverse();
    let mtime = fs::metadata(&copy).unwrap().modified().unwrap();
    plant_with_mtime(&copy, &second, mtime);
    assert!(wait_until(|| {
        a.poll();
        ea.pump();
        ea.count(unreadable("vault 2.bin")) == 2
    }));
    drain_for(&mut a, 3);
    ea.pump();
    assert_eq!(ea.count(unreadable("vault 2.bin")), 2, "{:?}", ea.seen);

    plant_with_mtime(&copy, &second, mtime + Duration::from_secs(2));
    assert!(
        drain_for(&mut a, 5) > 0,
        "rewrite produced no watcher signal"
    );
    ea.pump();
    assert_eq!(ea.count(unreadable("vault 2.bin")), 2, "{:?}", ea.seen);
    assert_eq!(fs::read(&copy).unwrap(), second);
}

/// 03 §2 D-1 for a conflict candidate that is not a regular file (or, for a package, not a
/// real directory): `create` makes it at the returned path. Reported once as unreadable,
/// never followed, opened, moved or absorbed.
fn unsafe_candidate_is_reported_once(create: impl FnOnce(&Path, &Path, &[u8]) -> PathBuf) {
    let (dir, path, mut a, mut b, _id) = two_devices();
    let outside = tempfile::tempdir().unwrap();
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    b.edit(|v| v.insert(Item::new("behind the link", Uuid::nil(), T0), T0))
        .unwrap();
    let candidate = create(dir.path(), outside.path(), &b.vault().unwrap().serialize());
    let name = candidate.file_name().unwrap().to_str().unwrap().to_owned();

    assert!(
        wait_until(|| {
            a.poll();
            ea.pump();
            ea.count(unreadable(&name)) == 1
        }),
        "{name}: {:?}",
        ea.seen
    );
    drain_for(&mut a, 3);
    ea.pump();
    assert_eq!(ea.count(unreadable(&name)), 1, "{:?}", ea.seen);
    assert!(fs::symlink_metadata(&candidate).is_ok(), "{name} was moved");
    assert!(!ea.any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. } | SyncEvent::Error(_))));
    assert_eq!(titles(&a), ["mail"]);
    assert!(!path.parent().unwrap().join("backups").exists());
    assert_eq!(on_disk(&path).unlock(&pw()).unwrap().items().count(), 1);
}

#[test]
fn symlinked_per_file_copy_is_reported_unreadable_once() {
    unsafe_candidate_is_reported_once(|dir, outside, valid| {
        let target = outside.join("target.bin");
        fs::write(&target, valid).unwrap();
        let link = dir.join("test.vault").join("vault 2.bin");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        link
    });
}

const MKFIFO: &str = "/usr/bin/mkfifo";

/// Whether the FIFO tests can run; prints why not when they cannot.
fn have_mkfifo(test: &str) -> bool {
    let ok = Path::new(MKFIFO).is_file();
    if !ok {
        eprintln!("skipping {test}: {MKFIFO} is missing");
    }
    ok
}

fn mkfifo(path: &Path) {
    let status = std::process::Command::new(MKFIFO)
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo {}", path.display());
}

#[test]
fn fifo_per_file_copy_is_reported_unreadable_once() {
    if !have_mkfifo("fifo_per_file_copy_is_reported_unreadable_once") {
        return;
    }
    unsafe_candidate_is_reported_once(|dir, _outside, _valid| {
        let fifo = dir.join("test.vault").join("vault 2.bin");
        mkfifo(&fifo);
        fifo
    });
}

/// A sibling package (a real directory) whose `vault.bin` is made by `make_inner`, staged
/// under a hidden name and renamed into place.
fn sibling_with_inner(dir: &Path, make_inner: impl FnOnce(&Path)) -> PathBuf {
    let staging = dir.join(".staging-package");
    fs::create_dir(&staging).unwrap();
    make_inner(&staging.join(VAULT_FILE_NAME));
    let package = dir.join("test 2.vault");
    fs::rename(&staging, &package).unwrap();
    package
}

#[test]
fn sibling_package_with_symlinked_vault_file_is_reported_unreadable_once() {
    unsafe_candidate_is_reported_once(|dir, outside, valid| {
        let target = outside.join("target.bin");
        fs::write(&target, valid).unwrap();
        sibling_with_inner(dir, |inner| {
            std::os::unix::fs::symlink(&target, inner).unwrap()
        })
    });
}

#[test]
fn sibling_package_with_fifo_vault_file_is_reported_unreadable_once() {
    if !have_mkfifo("sibling_package_with_fifo_vault_file_is_reported_unreadable_once") {
        return;
    }
    unsafe_candidate_is_reported_once(|dir, _outside, _valid| sibling_with_inner(dir, mkfifo));
}

#[test]
fn symlinked_sibling_package_is_reported_unreadable_once() {
    unsafe_candidate_is_reported_once(|dir, outside, valid| {
        let real = outside.join("real.vault");
        fs::create_dir(&real).unwrap();
        fs::write(real.join(VAULT_FILE_NAME), valid).unwrap();
        let link = dir.join("test 2.vault");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        link
    });
}

/// A candidate first reported while locked (the app may not show it then) is reported once
/// more by the next unlock, and then behaves like any other entry.
#[test]
fn unreadable_copy_seen_while_locked_is_reported_again_at_unlock() {
    let (_dir, path, mut a, _b, _id) = two_devices();
    assert!(matches!(a.lock(), LockOutcome::Clean));
    a.start_watching().unwrap();
    let mut ea = Events::new(&a);
    let copy = path.parent().unwrap().join("vault 2.bin");
    plant_until_reported(&mut a, &mut ea, &copy, &noise(512), 1);
    drain_for(&mut a, 3);
    ea.pump();
    assert_eq!(ea.count(unreadable("vault 2.bin")), 1);

    a.unlock(&pw()).unwrap();
    ea.pump();
    assert_eq!(ea.count(unreadable("vault 2.bin")), 2, "{:?}", ea.seen);
    plant(&copy, &noise(512));
    assert!(
        drain_for(&mut a, 5) > 0,
        "rewrite produced no watcher signal"
    );
    ea.pump();
    assert_eq!(ea.count(unreadable("vault 2.bin")), 2, "{:?}", ea.seen);
    assert!(copy.exists());
}
