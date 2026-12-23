//! Security review 2026-12-04 L-47 (one changed byte in `vault.bin` left no way out: restore
//! refused in every state) and L-48 (a provider's conflicted copy deleted while `vault.bin`
//! was behind). Scenarios ported from the review's reproductions (appendix A and B).

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crossbeam_channel::Receiver;
use tempfile::TempDir;
use vault_core::format::{Slot, VaultFile};
use vault_core::{Item, KdfParams, LockedVault, SecretString, SlotKind, Uuid, VaultError};
use vault_sync::{
    BackupKind, LockOutcome, NoopHooks, ResealControl, RestoreMode, RestoreOutcome, SaveBlocked,
    SyncError, SyncEvent, SyncedVault, VAULT_FILE_NAME,
};

const DEV_A: Uuid = Uuid::from_u128(0xA);
const DEV_B: Uuid = Uuid::from_u128(0xB);
const REPLACE: RestoreMode = RestoreMode::ReplaceUnopenable;

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn pw2() -> SecretString {
    SecretString::new("a different password".to_owned())
}

fn wrong() -> SecretString {
    SecretString::new("not the password".to_owned())
}

fn wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn bin(pkg: &Path) -> PathBuf {
    pkg.join(VAULT_FILE_NAME)
}

fn local(dir: &Path) -> PathBuf {
    dir.join("local")
}

/// `<dir>/test.vault` holding "bank", saved, with a backup of that state.
fn setup() -> (TempDir, PathBuf, SyncedVault, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v = SyncedVault::create(
        &path,
        &pw(),
        KdfParams::for_tests(),
        DEV_A,
        Arc::new(NoopHooks),
    )
    .unwrap();
    v.set_backups_dir(Some(local(dir.path())));
    insert(&mut v, "bank");
    v.save().unwrap();
    let backup = v.backup_now().unwrap();
    (dir, path, v, backup)
}

fn open(dir: &Path, path: &Path, dev: Uuid) -> SyncedVault {
    let mut v = SyncedVault::open(path, dev, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(local(dir)));
    v
}

fn insert(v: &mut SyncedVault, title: &str) {
    let now = wall_ms();
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), now), now))
        .unwrap();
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

/// Live titles of the vault file at `path`, opened with `password`.
fn titles_in(path: &Path, password: &SecretString) -> Result<Vec<String>, VaultError> {
    let v = LockedVault::parse(&fs::read(path).unwrap())?.unlock(password)?;
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    Ok(t)
}

/// Write `bytes` over `path` the way a sync client does (tmp + rename).
fn replace(path: &Path, bytes: &[u8]) {
    let tmp = path.with_extension("provider-tmp");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, path).unwrap();
}

fn drain(rx: &Receiver<SyncEvent>) -> Vec<SyncEvent> {
    rx.try_iter().collect()
}

fn corrupt_reported(events: &[SyncEvent]) -> bool {
    events.iter().any(|e| matches!(e, SyncEvent::CorruptOnDisk))
}

fn flip_at(bytes: &mut [u8], needle: &[u8]) {
    let at = bytes
        .windows(needle.len())
        .position(|w| w == needle)
        .expect("bytes present in the file");
    bytes[at + needle.len() / 2] ^= 0x01;
}

/// The edits of the report, each without the key, that still parse. The report's third
/// form, the prefix version relabelled one version down (5 -> 4 since format 5), is no
/// longer tampering since `MIN_FORMAT_VERSION = 5` (package 7b): such a file is in a previous
/// format, refused and left alone; its rows are the `relabel_*` tests below.
#[derive(Debug, Clone, Copy)]
enum Form {
    /// One bit in the password slot's wrapped key.
    Slot,
    /// One bit in the password slot plus one in the first item record.
    SlotAndRecord,
}

const FORMS: [Form; 2] = [Form::Slot, Form::SlotAndRecord];

fn tamper(path: &Path, form: Form) -> Vec<u8> {
    let file = bin(path);
    let mut bytes = fs::read(&file).unwrap();
    let parsed = VaultFile::parse(&bytes).unwrap();
    let wrapped = parsed
        .header
        .slots
        .iter()
        .find_map(|s| match s {
            Slot::Key(k) if k.kind == SlotKind::Password => Some(k.wrapped_key),
            _ => None,
        })
        .unwrap();
    flip_at(&mut bytes, &wrapped);
    if matches!(form, Form::SlotAndRecord) {
        flip_at(&mut bytes, &parsed.items[0].ct);
    }
    assert!(LockedVault::parse(&bytes).is_ok(), "{form:?}: still parses");
    replace(&file, &bytes);
    bytes
}

fn unsaved(v: &SyncedVault) -> Vec<PathBuf> {
    v.backups()
        .unwrap()
        .into_iter()
        .filter(|b| b.kind == BackupKind::Unsaved)
        .map(|b| b.path)
        .collect()
}

/// Contents of the damaged copies in this vault's local backups folder, newest first.
fn damaged(v: &SyncedVault) -> Vec<Vec<u8>> {
    let Ok(rd) = fs::read_dir(v.backups_vault_dir().unwrap()) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = rd
        .map(|e| e.unwrap().path())
        .filter(|p| p.to_str().unwrap().contains("-damaged"))
        .collect();
    files.sort();
    files.reverse();
    files.iter().map(|p| fs::read(p).unwrap()).collect()
}

// ---- L-47: unlocked ----

/// Unlocked: each form either heals at once (the slot bit alone: the manifest fails under our
/// key) or stands as a key mismatch that the re-entered password turns into "corrupt" (rule
/// 2): ours wins, the next save rewrites the file. Before that, a plain restore still
/// refuses and a wrong password heals nothing.
#[test]
fn unlocked_forms_heal_on_the_password() {
    for form in FORMS {
        let (_dir, path, mut v, backup) = setup();
        let events = v.subscribe();
        tamper(&path, form);
        insert(&mut v, "edit after the plant");
        match form {
            Form::Slot => {
                v.save().unwrap();
                assert!(corrupt_reported(&drain(&events)), "{form:?}");
            }
            Form::SlotAndRecord => {
                let e = v.save().unwrap_err();
                assert!(matches!(e, SyncError::KeyMismatch), "{form:?}: {e:?}");
                let e = v.restore_from(&backup, &pw()).unwrap_err();
                assert!(matches!(e, SyncError::KeyMismatch), "{form:?}: {e:?}");
                let e = v.unlock(&wrong()).unwrap_err();
                assert!(
                    matches!(e, SyncError::Vault(VaultError::WrongPassword)),
                    "{form:?}: {e:?}"
                );
                assert!(
                    !corrupt_reported(&drain(&events)),
                    "{form:?}: a typo heals nothing"
                );
                v.unlock(&pw()).unwrap();
                assert!(corrupt_reported(&drain(&events)), "{form:?}");
                assert!(v.is_dirty());
                v.save().unwrap();
            }
        }
        assert_eq!(
            titles_in(&bin(&path), &pw()).unwrap(),
            ["bank", "edit after the plant"],
            "{form:?}: rewritten from memory"
        );
        let outcome = v.restore_from(&backup, &pw()).unwrap();
        assert!(
            matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
            "{form:?}"
        );
    }
}

/// Unlocked with the opt-in: the password re-verifies the file as `unlock` does, so rule 2
/// keeps ours and the backup is restamped in (nothing replaced verbatim). (The relabel row
/// is `relabel_unlocked_with_the_opt_in_is_refused_and_nothing_is_written`.)
#[test]
fn unlocked_forms_with_the_opt_in_restamp() {
    let form = Form::SlotAndRecord;
    let (_dir, path, mut v, backup) = setup();
    tamper(&path, form);
    insert(&mut v, "edit after the plant");
    assert!(matches!(v.save(), Err(SyncError::KeyMismatch)));
    let outcome = v.restore_from_with(&backup, &pw(), REPLACE).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{form:?}: {outcome:?}"
    );
    assert_eq!(titles(&v), ["bank"]);
    assert_eq!(titles_in(&bin(&path), &pw()).unwrap(), ["bank"], "{form:?}");
}

// ---- L-47: locked in the same process ----

/// Locked (tampered while locked, or while unlocked then locked): the session holds the copy
/// it verified, so the password proves the file was tampered with (rule 2): the verified
/// copy opens, `CorruptOnDisk`, the next save rewrites; a restore works with or without the
/// opt-in (restamped).
#[test]
fn locked_forms_heal_and_restore() {
    for form in FORMS {
        for opt_in in [false, true] {
            let (_dir, path, mut v, backup) = setup();
            let _ = v.lock();
            let planted = tamper(&path, form);
            let events = v.subscribe();
            let mode = if opt_in {
                REPLACE
            } else {
                RestoreMode::KeepUnopenable
            };
            let outcome = v.restore_from_with(&backup, &pw(), mode).unwrap();
            assert!(
                matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
                "{form:?} {opt_in}: {outcome:?}"
            );
            assert!(corrupt_reported(&drain(&events)), "{form:?} {opt_in}");
            assert_eq!(titles_in(&bin(&path), &pw()).unwrap(), ["bank"]);
            // The rewritten file is kept as a damaged copy, never as a listed snapshot.
            assert_eq!(
                damaged(&v),
                std::slice::from_ref(&planted),
                "{form:?} {opt_in}"
            );
            assert!(
                v.backups()
                    .unwrap()
                    .iter()
                    .all(|b| fs::read(&b.path).unwrap() != planted),
                "{form:?} {opt_in}"
            );
        }
        // Plain unlock heals as well.
        let (_dir, path, mut v, _backup) = setup();
        insert(&mut v, "kept");
        v.save().unwrap();
        tamper(&path, form);
        // Tampered while unlocked (a key mismatch for two forms), then locked.
        let _ = v.save();
        let _ = v.lock();
        v.unlock(&pw()).unwrap();
        v.save().unwrap();
        assert_eq!(
            titles_in(&bin(&path), &pw()).unwrap(),
            ["bank", "kept"],
            "{form:?}"
        );
    }
}

// ---- L-47: fresh process ----

/// A fresh process has verified nothing: the password fails and a plain restore refuses as
/// before; the backups list (header-validated) is there while locked; the opt-in keeps the
/// file byte for byte as an Unsaved copy and replaces it with the backup.
#[test]
fn fresh_process_forms_restore_only_with_the_opt_in() {
    for form in FORMS {
        let (dir, path, v, backup) = setup();
        drop(v);
        let planted = tamper(&path, form);
        let mut f = open(dir.path(), &path, DEV_A);
        let listed = f.backups().unwrap();
        assert!(
            listed.iter().any(|b| b.path == backup && b.validated),
            "{form:?}: listed while locked: {listed:?}"
        );
        let e = f.unlock(&pw()).unwrap_err();
        assert!(
            matches!(e, SyncError::Vault(VaultError::WrongPassword)),
            "{form:?}: {e:?}"
        );
        let e = f.restore_from(&backup, &pw()).unwrap_err();
        assert!(matches!(e, SyncError::Locked), "{form:?}: {e:?}");
        assert_eq!(fs::read(bin(&path)).unwrap(), planted);
        assert!(f.vault().is_none());

        let outcome = f.restore_from_with(&backup, &pw(), REPLACE).unwrap();
        assert_eq!(outcome, RestoreOutcome::Replaced, "{form:?}");
        assert_eq!(fs::read(bin(&path)).unwrap(), fs::read(&backup).unwrap());
        let kept = unsaved(&f);
        assert_eq!(kept.len(), 1, "{form:?}");
        assert_eq!(
            fs::read(&kept[0]).unwrap(),
            planted,
            "{form:?}: byte for byte"
        );
        assert_eq!(titles(&f), ["bank"]);
        drop(f);
        let mut again = open(dir.path(), &path, DEV_A);
        again.unlock(&pw()).unwrap();
        assert_eq!(titles(&again), ["bank"]);
    }
}

// ---- the report's relabel form since `MIN_FORMAT_VERSION = 5` (package 7b) ----
//
// Until the switch a format 5 file relabelled 4 still parsed, failed every AAD, and was
// judged as tampering: healed (rewritten from the session under our key) or restored over.
// Now it is a file in a previous format: refused and left alone, like a file labelled 6.
// The old point of these rows, "a relabel cannot make us rewrite the vault key under it",
// holds more strongly: nothing is written at all, in any state, with or without the opt-in.

/// `vault.bin` relabelled 4 (5 -> 4, as the report's form), returning those bytes.
fn relabel(path: &Path) -> Vec<u8> {
    let file = bin(path);
    let mut bytes = fs::read(&file).unwrap();
    assert_eq!(
        u16::from_be_bytes([bytes[4], bytes[5]]),
        vault_core::FORMAT_VERSION
    );
    bytes[4..6].copy_from_slice(&4u16.to_be_bytes());
    replace(&file, &bytes);
    bytes
}

fn older_blocked<T: std::fmt::Debug>(r: Result<T, SyncError>) -> bool {
    matches!(r, Err(SyncError::SaveBlocked(SaveBlocked::OlderVersion(4))))
}

/// Unlocked (was `unlocked_forms_heal_on_the_password`, verdict "healed"): the save and a
/// restore are refused; a wrong password is still wrong; the right one is no longer "proof
/// of tampering": no `CorruptOnDisk`, nothing healed, still blocked, the edit kept in memory.
/// The file never changes; once a valid file of this vault is back the edit is saved and the
/// restore works again.
#[test]
fn relabel_unlocked_is_blocked_never_healed_and_nothing_is_written() {
    let (_dir, path, mut v, backup) = setup();
    let valid = fs::read(bin(&path)).unwrap();
    let events = v.subscribe();
    let planted = relabel(&path);
    insert(&mut v, "edit after the plant");
    assert!(older_blocked(v.save()));
    assert!(older_blocked(v.restore_from(&backup, &pw())));
    let e = v.unlock(&wrong()).unwrap_err();
    assert!(
        matches!(e, SyncError::Vault(VaultError::WrongPassword)),
        "{e:?}"
    );
    v.unlock(&pw()).unwrap();
    assert!(older_blocked(v.save()));
    assert!(v.is_dirty());
    assert!(!corrupt_reported(&drain(&events)), "not judged as damage");
    assert_eq!(fs::read(bin(&path)).unwrap(), planted, "never healed");
    assert!(damaged(&v).is_empty());

    replace(&bin(&path), &valid);
    v.save().unwrap();
    assert_eq!(
        titles_in(&bin(&path), &pw()).unwrap(),
        ["bank", "edit after the plant"]
    );
    let outcome = v.restore_from(&backup, &pw()).unwrap();
    assert!(matches!(
        outcome,
        RestoreOutcome::Restamped { saved: true, .. }
    ));
}

/// Unlocked with the opt-in (was `unlocked_forms_with_the_opt_in_restamp`, verdict
/// "restamped"): refused; the file stays and no copy of it is made.
#[test]
fn relabel_unlocked_with_the_opt_in_is_refused_and_nothing_is_written() {
    let (_dir, path, mut v, backup) = setup();
    let planted = relabel(&path);
    insert(&mut v, "edit after the plant");
    assert!(older_blocked(v.save()));
    assert!(unsaved(&v).is_empty());
    assert!(older_blocked(v.restore_from_with(&backup, &pw(), REPLACE)));
    assert_eq!(fs::read(bin(&path)).unwrap(), planted);
    // The only thing written: the session's unsaved edit, kept aside before the refusal as
    // `restore_from` documents ("only state that exists solely in memory"), never the file.
    let kept = unsaved(&v);
    assert_eq!(kept.len(), 1);
    assert_eq!(
        titles_in(&kept[0], &pw()).unwrap(),
        ["bank", "edit after the plant"]
    );
    assert_eq!(titles(&v), ["bank", "edit after the plant"]);
}

/// Locked (was `locked_forms_heal_and_restore`, verdict "healed, `CorruptOnDisk`, restored,
/// kept as a damaged copy"): a restore with or without the opt-in is refused and leaves the
/// session locked; no damaged copy; the plain unlock opens the verified copy with saving
/// blocked and heals nothing; a lock with the edit keeps it aside. The file never changes.
#[test]
fn relabel_locked_is_neither_healed_nor_restored_and_nothing_is_written() {
    for opt_in in [false, true] {
        let (_dir, path, mut v, backup) = setup();
        let _ = v.lock();
        let planted = relabel(&path);
        let events = v.subscribe();
        let mode = if opt_in {
            REPLACE
        } else {
            RestoreMode::KeepUnopenable
        };
        assert!(older_blocked(v.restore_from_with(&backup, &pw(), mode)));
        assert!(v.vault().is_none(), "{opt_in}: locked again");
        assert!(!corrupt_reported(&drain(&events)), "{opt_in}");
        assert!(damaged(&v).is_empty(), "{opt_in}");
        assert_eq!(fs::read(bin(&path)).unwrap(), planted, "{opt_in}");
        assert!(
            v.backups()
                .unwrap()
                .iter()
                .all(|b| fs::read(&b.path).unwrap() != planted),
            "{opt_in}"
        );
    }
    // Tampered while unlocked, then locked and unlocked: nothing healed.
    let (_dir, path, mut v, _backup) = setup();
    insert(&mut v, "kept");
    v.save().unwrap();
    let planted = relabel(&path);
    insert(&mut v, "unsaved");
    assert!(older_blocked(v.save()));
    let LockOutcome::Snapshotted(kept) = v.lock() else {
        panic!("the edit was not kept aside");
    };
    assert_eq!(
        titles_in(&kept, &pw()).unwrap(),
        ["bank", "kept", "unsaved"]
    );
    v.unlock(&pw()).unwrap();
    assert!(!v.is_dirty(), "nothing to rewrite");
    assert!(older_blocked(v.save()));
    assert_eq!(v.save_blocked(), Some(SaveBlocked::OlderVersion(4)));
    assert_eq!(fs::read(bin(&path)).unwrap(), planted);
}

/// Fresh process (was `fresh_process_forms_restore_only_with_the_opt_in`, verdict
/// "replaced by the backup with the opt-in"): the package does not open at all, so there is
/// no session to restore through, with or without the opt-in; the file stays.
#[test]
fn relabel_in_a_fresh_process_does_not_open_and_nothing_is_written() {
    let (_dir, path, v, _backup) = setup();
    drop(v);
    let planted = relabel(&path);
    let r = SyncedVault::open(&path, DEV_A, Arc::new(NoopHooks));
    assert!(
        matches!(r, Err(SyncError::Vault(VaultError::UnsupportedVersion(4)))),
        "{:?}",
        r.map(|_| ())
    );
    assert_eq!(fs::read(bin(&path)).unwrap(), planted);
}

/// The opt-in never reaches past the backups folder: a symlink in it and a copy elsewhere are
/// refused as before, nothing written.
#[test]
fn opt_in_refuses_a_symlinked_or_outside_backup() {
    let (dir, path, v, backup) = setup();
    drop(v);
    let planted = tamper(&path, Form::Slot);
    let mut f = open(dir.path(), &path, DEV_A);
    let link = backup.with_file_name("test-2020-01-01T00-00-00Z.vault.bin");
    std::os::unix::fs::symlink(&backup, &link).unwrap();
    let e = f.restore_from_with(&link, &pw(), REPLACE).unwrap_err();
    assert!(matches!(e, SyncError::UnsafePackageEntry(_)), "{e:?}");
    let outside = dir.path().join("test-2020-01-01T00-00-00Z.vault.bin");
    fs::copy(&backup, &outside).unwrap();
    let e = f.restore_from_with(&outside, &pw(), REPLACE).unwrap_err();
    assert!(matches!(e, SyncError::NotABackup(_)), "{e:?}");
    assert_eq!(fs::read(bin(&path)).unwrap(), planted);
    assert!(unsaved(&f).is_empty());
}

// ---- L-47: genuine changes elsewhere are not healed ----

/// Another Mac changed the password while this one was locked: not tampering (new slot ids,
/// new salt). A plain restore refuses; the opt-in replaces, keeping the other Mac's file.
#[test]
fn password_changed_elsewhere_is_replaced_only_with_the_opt_in() {
    let (dir, path, mut a, backup) = setup();
    let _ = a.lock();
    let mut b = open(dir.path(), &path, DEV_B);
    b.unlock(&pw()).unwrap();
    let now = wall_ms();
    b.edit(|v| v.change_password(&pw(), &pw2(), KdfParams::for_tests(), now))
        .unwrap()
        .unwrap();
    b.save().unwrap();
    drop(b);
    let theirs = fs::read(bin(&path)).unwrap();

    let events = a.subscribe();
    assert!(matches!(
        a.unlock(&pw()),
        Err(SyncError::FileChangedSinceVerified(_))
    ));
    assert!(matches!(
        a.restore_from(&backup, &pw()),
        Err(SyncError::Locked)
    ));
    assert!(!corrupt_reported(&drain(&events)));
    assert_eq!(fs::read(bin(&path)).unwrap(), theirs);

    let outcome = a.restore_from_with(&backup, &pw(), REPLACE).unwrap();
    assert_eq!(outcome, RestoreOutcome::Replaced);
    let kept = unsaved(&a);
    assert_eq!(kept.len(), 1);
    assert_eq!(fs::read(&kept[0]).unwrap(), theirs);
    assert_eq!(titles_in(&bin(&path), &pw()).unwrap(), ["bank"]);
}

/// The file a `Replaced` restore kept (another Mac's real vault after a password change,
/// replaced by mistake) stays listed as a validated Unsaved copy, outside the hourly rule and
/// retention, and restores with its own password through the ordinary path.
#[test]
fn replaced_file_stays_listed_and_restorable_with_its_own_password() {
    let (dir, path, mut a, backup) = setup();
    let _ = a.lock();
    let mut b = open(dir.path(), &path, DEV_B);
    b.unlock(&pw()).unwrap();
    insert(&mut b, "made on B");
    let now = wall_ms();
    b.edit(|v| v.change_password(&pw(), &pw2(), KdfParams::for_tests(), now))
        .unwrap()
        .unwrap();
    b.save().unwrap();
    drop(b);
    let theirs = fs::read(bin(&path)).unwrap();
    assert_eq!(
        a.restore_from_with(&backup, &pw(), REPLACE).unwrap(),
        RestoreOutcome::Replaced
    );
    let listed = a.backups().unwrap();
    let kept = listed
        .iter()
        .find(|b| fs::read(&b.path).unwrap() == theirs)
        .expect("listed");
    assert_eq!(kept.kind, BackupKind::Unsaved);
    assert!(kept.validated);
    let kept = kept.path.clone();

    // Saves never prune it (retention runs on snapshots only).
    insert(&mut a, "after");
    a.save().unwrap();
    a.backup_now().unwrap();
    assert!(kept.exists());

    // Its own password brings its content back (same vault key: restamped).
    let outcome = a.restore_from(&kept, &pw2()).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{outcome:?}"
    );
    assert_eq!(titles(&a), ["bank", "made on B"]);
    assert!(kept.exists());
}

/// Another Mac replaced the key, password kept: a key event, never corruption; a wrong
/// password heals nothing, the right one adopts the file.
#[test]
fn key_replacement_elsewhere_is_not_healed() {
    let (dir, path, mut a, backup) = setup();
    let mut b = open(dir.path(), &path, DEV_B);
    b.unlock(&pw()).unwrap();
    b.rotate_key(&pw(), None, None, wall_ms(), &mut |_| {
        ResealControl::Continue
    })
    .unwrap();
    drop(b);
    let events = a.subscribe();
    insert(&mut a, "mine");
    assert!(matches!(a.save(), Err(SyncError::KeyMismatch)));
    assert!(matches!(
        a.unlock(&wrong()),
        Err(SyncError::Vault(VaultError::WrongPassword))
    ));
    assert!(matches!(
        a.restore_from(&backup, &pw()),
        Err(SyncError::KeyMismatch)
    ));
    a.unlock(&pw()).unwrap();
    assert!(!corrupt_reported(&drain(&events)));
    a.save().unwrap();
    assert_eq!(titles_in(&bin(&path), &pw()).unwrap(), ["bank", "mine"]);
}

/// Another Mac replaced the key and the password: the old password fails on the file and
/// opens the verified copy, but the slots are new: not healed, a plain restore refuses. The
/// opt-in keeps memory and the other Mac's file as Unsaved copies and replaces it.
#[test]
fn key_and_password_replaced_elsewhere_is_replaced_only_with_the_opt_in() {
    let (dir, path, mut a, backup) = setup();
    let mut b = open(dir.path(), &path, DEV_B);
    b.unlock(&pw()).unwrap();
    let kdf = KdfParams::for_tests();
    b.rotate_key(&pw(), Some(&pw2()), Some(kdf), wall_ms(), &mut |_| {
        ResealControl::Continue
    })
    .unwrap();
    drop(b);
    let theirs = fs::read(bin(&path)).unwrap();
    let events = a.subscribe();
    insert(&mut a, "mine");
    assert!(matches!(a.save(), Err(SyncError::KeyMismatch)));
    assert!(matches!(
        a.unlock(&pw()),
        Err(SyncError::Vault(VaultError::WrongPassword))
    ));
    assert!(matches!(
        a.restore_from(&backup, &pw()),
        Err(SyncError::KeyMismatch)
    ));
    assert!(!corrupt_reported(&drain(&events)));
    assert_eq!(fs::read(bin(&path)).unwrap(), theirs);

    let outcome = a.restore_from_with(&backup, &pw(), REPLACE).unwrap();
    assert_eq!(outcome, RestoreOutcome::Replaced);
    let kept = unsaved(&a);
    assert!(
        kept.iter().any(|p| fs::read(p).unwrap() == theirs),
        "the other Mac's file is kept"
    );
    assert!(
        kept.iter()
            .any(|p| titles_in(p, &pw()).is_ok_and(|t| t.contains(&"mine".to_owned()))),
        "memory is kept"
    );
    assert_eq!(titles_in(&bin(&path), &pw()).unwrap(), ["bank"]);
    assert_eq!(titles(&a), ["bank"]);
    // The other Mac's password opens the kept copy, not vault.bin.
    assert!(titles_in(&bin(&path), &pw2()).is_err());
}

// ---- L-48 ----

const COPY: &str = "vault (Mac's conflicted copy 2026-12-04).bin";

/// A watched session holding "old item" and "NEWEST EDIT"; returns (other device's older
/// file, this Mac's newest file).
fn l48_setup() -> (TempDir, PathBuf, SyncedVault, Vec<u8>, Vec<u8>) {
    let (dir, path, mut v, _backup) = setup();
    insert(&mut v, "old item");
    v.save().unwrap();
    let older = fs::read(bin(&path)).unwrap();
    insert(&mut v, "NEWEST EDIT");
    v.save().unwrap();
    let mine = fs::read(bin(&path)).unwrap();
    (dir, path, v, older, mine)
}

/// The report's forced timing: the provider puts this Mac's newest file in a conflicted copy
/// and the other device's older one at `vault.bin`, and the copy is handled before the
/// primary's event (the watcher starts after both landed; its start-up scan queues the copy
/// synchronously, the debounce keeps the primary out of this poll). After the copy is
/// deleted, `vault.bin` holds the newest edits.
#[test]
fn copy_is_deleted_only_once_the_primary_holds_its_state() {
    let (_dir, path, mut v, older, mine) = l48_setup();
    let copy = path.join(COPY);
    fs::write(&copy, &mine).unwrap();
    replace(&bin(&path), &older);
    let events = v.subscribe();
    v.start_watching().unwrap();
    v.poll();
    let seen = drain(&events);
    assert!(
        seen.iter()
            .any(|e| matches!(e, SyncEvent::ConflictAbsorbed { .. })),
        "{seen:?}"
    );
    assert!(!copy.exists());
    assert_eq!(
        titles_in(&bin(&path), &pw()).unwrap(),
        ["NEWEST EDIT", "bank", "old item"]
    );
    assert!(!v.is_dirty());
}

/// Ordinary case: the copy equals what is on disk and in memory: deleted, `vault.bin` not
/// written again.
#[test]
fn copy_equal_to_disk_causes_no_write() {
    let (_dir, path, mut v, _older, mine) = l48_setup();
    let before = fs::symlink_metadata(bin(&path)).unwrap();
    let copy = path.join(COPY);
    fs::write(&copy, &mine).unwrap();
    v.start_watching().unwrap();
    v.poll();
    assert!(!copy.exists());
    let after = fs::symlink_metadata(bin(&path)).unwrap();
    assert_eq!(
        (before.ino(), before.mtime(), before.mtime_nsec()),
        (after.ino(), after.mtime(), after.mtime_nsec()),
        "no extra write"
    );
    assert_eq!(fs::read(bin(&path)).unwrap(), mine);
}

/// The write that would bring `vault.bin` up to date fails (not durable): the copy stays.
#[test]
fn failed_write_keeps_the_copy() {
    let (_dir, path, mut v, older, mine) = l48_setup();
    let copy = path.join(COPY);
    fs::write(&copy, &mine).unwrap();
    replace(&bin(&path), &older);
    v.start_watching().unwrap();
    vault_sync::fail_next_dir_syncs_for_tests(1);
    v.poll();
    assert!(copy.exists(), "kept for the next attempt");
    assert!(v.is_dirty());
}

// ---- Code review 2026-12-05 ----

/// Another Mac restores, verbatim, a backup from before a password change and key rotation
/// (the opt-in from its unlock screen). The unlocked Mac's password opens its verified copy,
/// not the file, but the file's slots are other ones: a genuine change, never tampering; the
/// deliberate restore is not overwritten.
#[test]
fn verbatim_restore_elsewhere_is_not_tampering() {
    let (dir, path, mut a, old_backup) = setup();
    a.rotate_key(
        &pw(),
        Some(&pw2()),
        Some(KdfParams::for_tests()),
        wall_ms(),
        &mut |_| ResealControl::Continue,
    )
    .unwrap();
    let mut b = open(dir.path(), &path, DEV_B);
    let outcome = b.restore_from_with(&old_backup, &pw(), REPLACE).unwrap();
    assert_eq!(outcome, RestoreOutcome::Replaced);
    drop(b);
    let restored = fs::read(bin(&path)).unwrap();

    let events = a.subscribe();
    insert(&mut a, "mine");
    assert!(matches!(a.save(), Err(SyncError::KeyMismatch)));
    assert!(matches!(
        a.unlock(&pw2()),
        Err(SyncError::Vault(VaultError::WrongPassword))
    ));
    assert!(matches!(a.save(), Err(SyncError::KeyMismatch)));
    assert!(!corrupt_reported(&drain(&events)));
    assert_eq!(fs::read(bin(&path)).unwrap(), restored);
    assert!(damaged(&a).is_empty());
    // The restored file's own password opens it here too.
    a.unlock(&pw()).unwrap();
}

/// Another Mac saves a newer state (`title`), then one bit flips in one of its records.
/// Returns the planted bytes.
fn newer_with_flip(dir: &Path, path: &Path, title: &str, which: usize) -> Vec<u8> {
    let mut b = open(dir, path, DEV_B);
    b.unlock(&pw()).unwrap();
    insert(&mut b, title);
    b.save().unwrap();
    drop(b);
    let mut bytes = fs::read(bin(path)).unwrap();
    let parsed = VaultFile::parse(&bytes).unwrap();
    let rec = &parsed.items[which % parsed.items.len()].ct;
    flip_at(&mut bytes, rec);
    replace(&bin(path), &bytes);
    bytes
}

/// Before the in-memory vault rewrites a corrupt primary, that file is kept byte for byte as
/// a damaged copy (not listed); the same bytes again are not kept twice; at most five are
/// kept, the newest.
#[test]
fn corrupt_primary_is_kept_before_the_rewrite() {
    let (dir, path, mut a, _backup) = setup();
    let first = newer_with_flip(dir.path(), &path, "newer on B", 0);
    insert(&mut a, "mine");
    a.save().unwrap();
    assert_eq!(titles_in(&bin(&path), &pw()).unwrap(), ["bank", "mine"]);
    assert_eq!(damaged(&a), std::slice::from_ref(&first));
    assert!(
        a.backups()
            .unwrap()
            .iter()
            .all(|b| fs::read(&b.path).unwrap() != first),
        "never listed"
    );

    // The same bytes planted again: rewritten, not kept twice.
    replace(&bin(&path), &first);
    insert(&mut a, "again");
    a.save().unwrap();
    assert_eq!(damaged(&a).len(), 1);

    // Cap: seven more damaged files, five kept: the session's first incident and the four
    // newest (repeated flips cannot push the first one out).
    let mut planted = Vec::new();
    for i in 0..7 {
        planted.push(newer_with_flip(dir.path(), &path, &format!("b{i}"), i));
        insert(&mut a, &format!("a{i}"));
        a.save().unwrap();
    }
    let kept = damaged(&a);
    assert_eq!(kept.len(), 5);
    assert!(kept.contains(&first), "the first incident is kept");
    for p in &planted[3..] {
        assert!(kept.contains(p));
    }
}

/// The damaged copy cannot be written: the rewrite still happens, with an `Error` event.
#[test]
fn damaged_copy_failure_does_not_block_the_rewrite() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, path, mut a, _backup) = setup();
    let folder = a.backups_vault_dir().unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).unwrap();
    newer_with_flip(dir.path(), &path, "newer on B", 0);
    let events = a.subscribe();
    insert(&mut a, "mine");
    let saved = a.save();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).unwrap();
    saved.unwrap();
    assert_eq!(titles_in(&bin(&path), &pw()).unwrap(), ["bank", "mine"]);
    let seen = drain(&events);
    assert!(
        seen.iter()
            .any(|e| matches!(e, SyncEvent::Error(m) if m.contains("without keeping a copy"))),
        "{seen:?}"
    );
    assert!(damaged(&a).is_empty());
}

/// The opt-in, and a good file of this vault lands between the decision to replace and the
/// package lock: it is restamped into, never replaced verbatim.
#[test]
fn opt_in_never_replaces_a_good_file_that_landed() {
    let (dir, path, v, backup) = setup();
    drop(v);
    let good = fs::read(bin(&path)).unwrap();
    tamper(&path, Form::Slot);
    let mut f = open(dir.path(), &path, DEV_A);
    let target = bin(&path);
    vault_sync::before_next_restore_lock_for_tests(move || replace(&target, &good));
    let outcome = f.restore_from_with(&backup, &pw(), REPLACE).unwrap();
    assert!(
        matches!(outcome, RestoreOutcome::Restamped { saved: true, .. }),
        "{outcome:?}"
    );
    assert!(unsaved(&f).is_empty());
    assert_eq!(titles_in(&bin(&path), &pw()).unwrap(), ["bank"]);
}
