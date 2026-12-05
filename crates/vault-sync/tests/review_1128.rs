//! Security review 2026-11-28, vault-sync findings: L-30 (an authentic stale copy under a
//! later name must not evict newer snapshots), L-31 (quarantine restore authenticates), L-27
//! (an own snapshot counts for the hourly rule whatever its header), L-38
//! (`on_disk_freshness` is `None` for an unverified file).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tempfile::TempDir;
use vault_core::attachment::blob_file_name;
use vault_core::{Item, KdfParams, LockedVault, SecretString, SecretVec, UnlockedVault, Uuid};
use vault_sync::{
    AttachmentState, CloudError, CloudHooks, Freshness, NoopHooks, QUARANTINE_DIR_NAME,
    QUARANTINE_GRACE, SyncedVault, VAULT_FILE_NAME,
};

const NOW: u64 = 1_700_000_000_000;
const DEV: Uuid = Uuid::from_u128(0xA);
const DAY_SECS: u64 = 24 * 60 * 60;
const DAY: Duration = Duration::from_secs(DAY_SECS);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn setup() -> (TempDir, PathBuf, SyncedVault) {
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
    v.set_backups_dir(Some(local_root(&path)));
    (dir, path, v)
}

/// The local backups root for the package at `path`: `<its parent>/local`.
fn local_root(path: &Path) -> PathBuf {
    path.parent().unwrap().join("local")
}

/// This vault's local backups folder `<root>/<vault id>` (created if missing), read from the
/// package's `vault.bin` header.
fn backups_of(path: &Path) -> PathBuf {
    let id = LockedVault::parse(&fs::read(bin(path)).unwrap())
        .unwrap()
        .vault_id();
    let dir = local_root(path).join(id.to_string());
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn insert_at(v: &mut SyncedVault, title: &str, at: u64) -> Uuid {
    v.edit(|vault| vault.insert(Item::new(title, Uuid::nil(), at), at))
        .unwrap()
}

fn bin(package: &Path) -> PathBuf {
    package.join(VAULT_FILE_NAME)
}

/// `YYYY-MM-DDTHH-MM-SSZ` for unix seconds `secs` (H. Hinnant's civil_from_days).
fn stamp(secs: u64) -> String {
    let z = (secs / DAY_SECS) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let sod = secs % DAY_SECS;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}-{:02}-{:02}Z",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

// ---- L-30 ----

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// A package whose vault was created (header and slot stamps) at unix second `created_at`,
/// so snapshots planted under past names are not newer than their names.
fn setup_at(created_at: u64) -> (TempDir, PathBuf, SyncedVault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    let vault =
        UnlockedVault::create_with_created_at(&pw(), KdfParams::for_tests(), DEV, created_at);
    fs::write(bin(&path), vault.serialize()).unwrap();
    let mut v = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(local_root(&path)));
    v.unlock(&pw()).unwrap();
    (dir, path, v)
}

/// `<local backups folder>/test-<stamp of secs>.vault.bin`.
fn snap(path: &Path, secs: u64) -> PathBuf {
    backups_of(path).join(format!("test-{}.vault.bin", stamp(secs)))
}

/// Copy the current `vault.bin` to `to`.
fn copy_primary(path: &Path, to: &Path) {
    fs::write(to, fs::read(bin(path)).unwrap()).unwrap();
}

#[derive(Clone, Copy, PartialEq)]
enum Plant {
    Nothing,
    /// The vault's oldest file.
    Stale,
    /// The current `vault.bin` (newest content).
    Current,
}

/// Two genuine snapshots on each of four past days (06:00 and 12:00 UTC, each holding more
/// than the one before, stamped at its name), then an edit now, and `plant` copied to
/// 23:59:59 of each of those days. Returns the vault, `genuine` and `plants` after a
/// retention pass.
fn daily_scenario(plant: Plant) -> (TempDir, SyncedVault, Vec<PathBuf>, Vec<PathBuf>) {
    let today = now_secs() / DAY_SECS * DAY_SECS;
    let (dir, path, mut v) = setup_at(today - 10 * DAY_SECS);
    insert_at(&mut v, "mail", (today - 6 * DAY_SECS) * 1000);
    v.save().unwrap();
    let stale = fs::read(bin(&path)).unwrap();
    let mut genuine = Vec::new();
    for days_ago in [5, 4, 3, 2] {
        let day = today - days_ago * DAY_SECS;
        for hour in [6, 12] {
            let at = day + hour * 3600;
            insert_at(&mut v, &format!("{days_ago}-{hour}"), at * 1000);
            v.save().unwrap();
            genuine.push(snap(&path, at));
            copy_primary(&path, genuine.last().unwrap());
        }
    }
    insert_at(&mut v, "today", now_secs() * 1000);
    v.save().unwrap();
    let current = fs::read(bin(&path)).unwrap();
    let mut plants = Vec::new();
    for days_ago in [5, 4, 3, 2] {
        let p = snap(&path, today - (days_ago - 1) * DAY_SECS - 1);
        match plant {
            Plant::Nothing => continue,
            Plant::Stale => fs::write(&p, &stale).unwrap(),
            Plant::Current => fs::write(&p, &current).unwrap(),
        }
        plants.push(p);
    }
    v.backup_now().unwrap(); // a snapshot, then retention
    (dir, v, genuine, plants)
}

fn kept(paths: &[PathBuf]) -> Vec<bool> {
    paths.iter().map(|p| p.exists()).collect()
}

/// Control: without plants, the 12:00 snapshot holds each day and the 06:00 one goes. Each
/// deletion read the loser and its holder once for their records (L-49, 2026-12-05; their
/// freshness comes from the authentication, L-50); a second pass reads nothing new.
#[test]
fn l30_control_without_plants_prunes_as_before() {
    let (_dir, mut v, genuine, _) = daily_scenario(Plant::Nothing);
    assert_eq!(
        kept(&genuine),
        [false, true, false, true, false, true, false, true]
    );
    assert_eq!(v.backup_freshness_reads_for_tests(), 8);
    v.backup_now().unwrap();
    assert_eq!(v.backup_freshness_reads_for_tests(), 8);
    assert_eq!(kept(&genuine).iter().filter(|k| **k).count(), 4);
}

/// Attack: an authentic stale copy at 23:59:59 of each day holds every daily bucket. It is
/// older than the genuine snapshots there, so it protects nothing and they all survive.
#[test]
fn l30_authentic_stale_copy_does_not_evict_newer_snapshots() {
    let (_dir, _v, genuine, plants) = daily_scenario(Plant::Stale);
    assert!(
        kept(&genuine).iter().all(|k| *k),
        "genuine snapshot evicted"
    );
    assert!(
        kept(&plants).iter().all(|k| *k),
        "holders are never deleted"
    );
}

/// Attack: a copy of the current file at 23:59:59 of each day is authentic and newer than
/// everything, but its stamps are later than its name plus a day: it protects nothing.
#[test]
fn l30_current_copy_under_past_names_does_not_evict_daily_snapshots() {
    let (_dir, _v, genuine, plants) = daily_scenario(Plant::Current);
    assert!(
        kept(&genuine).iter().all(|k| *k),
        "genuine snapshot evicted"
    );
    assert!(kept(&plants).iter().all(|k| *k));
}

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's days_from_civil).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// Unix second of the first day of the month `n` months before the current one.
fn month_start(n: i64) -> u64 {
    let today = stamp(now_secs());
    let (y, m): (i64, i64) = (today[..4].parse().unwrap(), today[5..7].parse().unwrap());
    let idx = y * 12 + (m - 1) - n;
    days_from_civil(idx.div_euclid(12), idx.rem_euclid(12) + 1, 1) as u64 * DAY_SECS
}

/// One genuine snapshot on the 15th of each of `genuine` months ago (oldest first, stamped at
/// its name), an edit now, and the current file copied to the 28th 23:59:59 of each of
/// `plants` months ago; retention at multiplier 0.5 (18 monthly keepers). Returns `genuine`.
fn monthly_scenario(genuine: &[i64], plants: &[i64]) -> (TempDir, Vec<PathBuf>) {
    let (dir, path, mut v) = setup_at(month_start(30));
    v.set_retention_multiplier(0.5);
    let mut out = Vec::new();
    for &n in genuine.iter().rev() {
        let at = month_start(n) + 14 * DAY_SECS + 12 * 3600;
        insert_at(&mut v, &format!("{n}"), at * 1000);
        v.save().unwrap();
        out.push(snap(&path, at));
        copy_primary(&path, out.last().unwrap());
    }
    out.reverse();
    insert_at(&mut v, "today", now_secs() * 1000);
    v.save().unwrap();
    for &n in plants {
        copy_primary(&path, &snap(&path, month_start(n) + 28 * DAY_SECS - 1));
    }
    v.backup_now().unwrap();
    (dir, out)
}

/// Control for the monthly cap: 20 genuine months, 18 kept, the two oldest go.
#[test]
fn l30_monthly_cap_control_prunes_the_oldest() {
    let months: Vec<i64> = (3..=22).collect();
    let (_dir, genuine) = monthly_scenario(&months, &[]);
    let mut expect = vec![true; 18];
    expect.extend([false, false]);
    assert_eq!(kept(&genuine), expect);
}

/// Attack on the monthly-cap path: current copies fill the 18 newer months, so every genuine
/// snapshot is past the cap. The copies are newer than their names and displace nothing.
#[test]
fn l30_current_copies_do_not_evict_through_the_monthly_cap() {
    let plants: Vec<i64> = (3..=20).collect();
    let (_dir, genuine) = monthly_scenario(&[21, 22, 23, 24], &plants);
    assert_eq!(kept(&genuine), [true; 4], "genuine snapshot evicted");
}

/// After a restore to a state with fewer items, a pre-restore snapshot that shares a bucket
/// with a post-restore holder holding fewer items is kept; buckets wholly before or after the
/// restore prune as usual, and further passes keep exactly the same set (the extra keeps are
/// bounded by the pre-restore snapshots).
#[test]
fn l30_pre_restore_snapshots_with_more_items_are_kept_and_bounded() {
    let today = now_secs() / DAY_SECS * DAY_SECS;
    let (_dir, path, mut v) = setup_at(today - 12 * DAY_SECS);
    let at = |days_ago: u64, hour: u64| today - days_ago * DAY_SECS + hour * 3600;
    let step = |v: &mut SyncedVault, title: &str, t: u64| {
        insert_at(v, title, t * 1000);
        v.save().unwrap();
        let p = snap(&path, t);
        copy_primary(&path, &p);
        p
    };
    let one = step(&mut v, "a", at(9, 6)); // 1 item
    let two = step(&mut v, "b", at(9, 12)); // 2 items
    let pre = step(&mut v, "c", at(8, 6)); // 3 items, before the restore
    v.restore_from(&one, &pw()).unwrap(); // back to 1 item
    let post = step(&mut v, "d", at(8, 12)); // 2 items, newer stamps
    let seven_a = step(&mut v, "e", at(7, 6));
    let seven_b = step(&mut v, "f", at(7, 12));
    v.backup_now().unwrap();
    let all = [&one, &two, &pre, &post, &seven_a, &seven_b];
    let first: Vec<bool> = all.iter().map(|p| p.exists()).collect();
    // Since 2026-12-02 the restore is restamped at the real clock, so the holders after it
    // carry stamps newer than their (planted, past) names and are not trusted to stand in
    // for `seven_a`: kept as well (more kept is the safe side).
    assert_eq!(first, [false, true, true, true, true, true]);
    let backups = || fs::read_dir(backups_of(&path)).unwrap().count();
    let count = backups();
    v.backup_now().unwrap();
    let second: Vec<bool> = all.iter().map(|p| p.exists()).collect();
    assert_eq!(second, first);
    assert_eq!(backups(), count + 1, "only the new snapshot was added");
}

// ---- L-27 ----

/// A header past the 16 KiB check (here 200 key slots): the snapshot this session wrote still
/// counts for the hourly rule, so saves within the hour leave one snapshot.
#[test]
fn l27_oversized_header_does_not_snapshot_every_save() {
    let (_dir, path, mut v) = setup();
    v.edit(|vault| {
        for _ in 0..200 {
            vault.add_enclave_slot(&SecretVec::new(vec![7u8; 32]), NOW);
        }
    })
    .unwrap();
    v.save().unwrap(); // first save: one snapshot
    let bytes = fs::read(bin(&path)).unwrap();
    let header_len = u32::from_be_bytes(bytes[6..10].try_into().unwrap());
    assert!(header_len > 16 * 1024, "header is {header_len} bytes");
    for n in 0..4 {
        insert_at(&mut v, &format!("item {n}"), NOW + n);
        v.save().unwrap();
    }
    let snapshots = fs::read_dir(backups_of(&path)).unwrap().count();
    assert_eq!(snapshots, 1);
    // The listing counts it as ours for this session.
    assert!(v.backups().unwrap()[0].validated);

    // Rewritten after we wrote it (same bytes, new stamp): no longer ours, and its header
    // fails the check, so the next save takes a snapshot again.
    let ours = v.backups().unwrap()[0].path.clone();
    fs::write(&ours, fs::read(&ours).unwrap()).unwrap();
    assert!(!v.backups().unwrap().iter().any(|i| i.validated));
    insert_at(&mut v, "after", NOW + 10);
    v.save().unwrap();
    assert_eq!(fs::read_dir(backups_of(&path)).unwrap().count(), 2);
}

// ---- L-31 ----

/// Reports one chosen path as evicted and counts download requests for it.
#[derive(Default)]
struct Evicted {
    path: Mutex<Option<PathBuf>>,
    downloads: AtomicUsize,
}

impl CloudHooks for Evicted {
    fn is_evicted(&self, path: &Path) -> bool {
        self.path.lock().unwrap().as_deref() == Some(path)
    }
    fn ensure_downloaded(&self, path: &Path, _timeout: Duration) -> Result<(), CloudError> {
        if self.is_evicted(path) {
            self.downloads.fetch_add(1, Ordering::SeqCst);
            return Err(CloudError::Timeout);
        }
        Ok(())
    }
    fn pin(&self, _path: &Path) {}
}

/// An evicted (cloud-only) quarantined copy is never downloaded to be checked: it is not moved
/// back, and while the blob in place is missing it never expires.
#[test]
fn l31_evicted_quarantined_copy_stays_and_is_not_downloaded() {
    let hooks = Arc::new(Evicted::default());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("test.vault");
    let mut v =
        SyncedVault::create(&path, &pw(), KdfParams::for_tests(), DEV, hooks.clone()).unwrap();
    v.set_backups_dir(Some(local_root(&path)));
    let item = insert_at(&mut v, "mail", NOW);
    let x = v
        .add_attachment(item, "file.bin", &b"payload"[..], 7, NOW + 1)
        .unwrap();
    v.save().unwrap();
    let in_place = v.attachments_dir().join(blob_file_name(x));
    let qdir = v.attachments_dir().join(QUARANTINE_DIR_NAME);
    let copy = qdir.join(blob_file_name(x));
    fs::create_dir(&qdir).unwrap();
    fs::rename(&in_place, &copy).unwrap();
    *hooks.path.lock().unwrap() = Some(copy.clone());

    assert_eq!(v.attachment_state(x), AttachmentState::Missing);
    assert!(copy.exists() && !in_place.exists());
    v.set_prune_clock_offset_for_tests(QUARANTINE_GRACE + 2 * DAY);
    let _ = v.lock();
    v.unlock(&pw()).unwrap(); // unlock-time cleanup pass
    assert!(
        copy.exists(),
        "referenced, right-sized, nothing in place: kept"
    );
    assert_eq!(hooks.downloads.load(Ordering::SeqCst), 0);
    assert_eq!(v.blob_checks_for_tests(), 0, "never read");

    // Opening does not download it either.
    assert!(v.open_attachment(item, x).is_err());
    assert_eq!(hooks.downloads.load(Ordering::SeqCst), 0);

    // Downloaded (no longer evicted): opening verifies and restores it.
    *hooks.path.lock().unwrap() = None;
    assert_eq!(v.attachment_state(x), AttachmentState::Missing);
    assert_eq!(read_all(&v, item, x), b"payload");
    assert_eq!(v.attachment_state(x), AttachmentState::Present);
}

fn read_all(v: &SyncedVault, item: Uuid, id: Uuid) -> Vec<u8> {
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut v.open_attachment(item, id).unwrap(), &mut out).unwrap();
    out
}

/// The reviewer's scenario: right-sized junk planted as `orphaned/<id>.bin`, then a rollback
/// that quarantines the real blob as `<id>.bin.1`. Restoring the newest snapshot moves the
/// authentic copy back, not the junk; no referenced copy expires while the blob in place is
/// missing or does not authenticate; failed checks are not repeated.
#[test]
fn l31_quarantine_restore_authenticates_and_referenced_copies_never_expire() {
    let (_dir, path, mut v) = setup();
    let item = insert_at(&mut v, "mail", NOW);
    v.save().unwrap();
    let old = fs::read(bin(&path)).unwrap();
    let content = b"added after the old copy";
    let x = v
        .add_attachment(
            item,
            "file.bin",
            &content[..],
            content.len() as u64,
            NOW + 1,
        )
        .unwrap();
    v.save().unwrap();
    let newest = v.backup_now().unwrap();
    let in_place = v.attachments_dir().join(blob_file_name(x));
    let size = fs::metadata(&in_place).unwrap().len() as usize;
    let qdir = v.attachments_dir().join(QUARANTINE_DIR_NAME);
    let junk = qdir.join(blob_file_name(x));
    let real = qdir.join(format!("{}.1", blob_file_name(x)));
    fs::create_dir(&qdir).unwrap();
    fs::write(&junk, vec![0x5A; size]).unwrap();
    drop(v);
    fs::write(bin(&path), &old).unwrap();

    // App restart on the rolled-back file: cleanup quarantines the real blob next to the junk.
    let mut v = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(local_root(&path)));
    v.set_prune_clock_offset_for_tests(2 * DAY);
    v.unlock(&pw()).unwrap();
    assert!(real.exists() && !in_place.exists());

    v.restore_from(&newest, &pw()).unwrap();
    assert!(!real.exists(), "the authentic copy moved back");
    assert!(junk.exists(), "the junk stays in quarantine");
    assert_eq!(v.attachment_state(x), AttachmentState::Present);
    assert_eq!(read_all(&v, item, x), content);

    // Junk in place, the authentic copy in quarantine, everything past both grace periods:
    // the referenced id's copies are kept.
    fs::rename(&in_place, &real).unwrap();
    fs::write(&in_place, vec![0x5A; size]).unwrap();
    v.set_prune_clock_offset_for_tests(3 * DAY + QUARANTINE_GRACE);
    let _ = v.lock();
    v.unlock(&pw()).unwrap(); // unlock-time cleanup pass
    assert!(
        real.exists(),
        "authentic copy expired while the blob in place is junk"
    );
    assert!(junk.exists());

    // Blob in place gone: the state query only reports (no check, no move); opening restores
    // the authentic copy, not the junk.
    fs::remove_file(&in_place).unwrap();
    let checks = v.blob_checks_for_tests();
    assert_eq!(v.attachment_state(x), AttachmentState::Missing);
    assert_eq!(
        v.blob_checks_for_tests(),
        checks,
        "attachment_state authenticated"
    );
    assert!(real.exists());
    assert_eq!(read_all(&v, item, x), content);
    assert!(!real.exists() && junk.exists());
    assert_eq!(v.attachment_state(x), AttachmentState::Present);

    // Only the junk left and nothing in place: Missing, the junk is kept (referenced, nothing
    // authentic in place) and checked once, not on every open.
    fs::remove_file(&in_place).unwrap();
    assert!(v.open_attachment(item, x).is_err());
    let checks = v.blob_checks_for_tests();
    for _ in 0..3 {
        assert_eq!(v.attachment_state(x), AttachmentState::Missing);
        assert!(v.open_attachment(item, x).is_err());
    }
    assert_eq!(v.blob_checks_for_tests(), checks, "junk re-verified");
    let _ = v.lock();
    v.unlock(&pw()).unwrap();
    assert!(junk.exists(), "referenced and missing: never expires");
}

// ---- L-38 ----

/// `bytes` with every CBOR encoding of `from` (a u64 above u32) replaced by `to`.
fn rewrite_u64(bytes: &[u8], from: u64, to: u64) -> Vec<u8> {
    let mut needle = vec![0x1b];
    needle.extend_from_slice(&from.to_be_bytes());
    let mut out = bytes.to_vec();
    let mut hits = 0;
    for i in 0..out.len().saturating_sub(needle.len() - 1) {
        if out[i..i + needle.len()] == needle[..] {
            out[i + 1..i + needle.len()].copy_from_slice(&to.to_be_bytes());
            hits += 1;
        }
    }
    assert!(hits > 0, "stamp not found");
    out
}

/// Replace `vault.bin` atomically and make the next `poll` reconcile it.
fn plant_and_poll(v: &mut SyncedVault, file: &Path, bytes: &[u8]) {
    let tmp = file.with_extension("planted");
    fs::write(&tmp, bytes).unwrap();
    fs::rename(&tmp, file).unwrap();
    v.simulate_signal_overflow_for_tests();
    v.poll();
}

/// A same-id file with a rewritten item stamp parses (its plaintext says the far future) but
/// never opens with the key. `on_disk_freshness` never reports it.
#[test]
fn l38_unverified_file_has_no_freshness() {
    let (_dir, path, mut v) = setup();
    insert_at(&mut v, "mail", NOW);
    v.save().unwrap();
    let genuine = v.on_disk_freshness().unwrap();
    let forged = rewrite_u64(&fs::read(bin(&path)).unwrap(), NOW, u64::MAX - 255);
    let planted = Freshness::of(&LockedVault::parse(&forged).unwrap());
    assert_eq!(planted.max_item_modified_at, Some(u64::MAX - 255));
    v.start_watching().unwrap();

    // Unlocked: the file fails its integrity check and is never adopted.
    plant_and_poll(&mut v, &bin(&path), &forged);
    assert_eq!(v.on_disk_freshness(), Some(genuine));
    v.save().unwrap(); // rewrites the corrupt primary

    // Locked: adopted unverified (what the next unlock opens): no freshness.
    let _ = v.lock();
    assert_eq!(v.on_disk_freshness(), Some(genuine));
    plant_and_poll(&mut v, &bin(&path), &forged);
    assert_eq!(v.on_disk_freshness(), None);
    // The unlock finds it tampered and opens the last verified version again.
    v.unlock(&pw()).unwrap();
    assert_eq!(v.on_disk_freshness(), Some(genuine));
    v.save().unwrap();
    drop(v);

    // A fresh process has verified nothing until it unlocks.
    fs::write(bin(&path), &forged).unwrap();
    let v = SyncedVault::open(&path, DEV, Arc::new(NoopHooks)).unwrap();
    assert_eq!(v.on_disk_freshness(), None);
}

/// An unlocked handle whose on-disk file no longer opens with its key (here re-keyed by
/// another handle) reports no freshness until it re-verifies with the password.
#[test]
fn l38_key_mismatch_has_no_freshness() {
    let (_dir, path, mut a) = setup();
    insert_at(&mut a, "mail", NOW);
    a.save().unwrap();
    a.start_watching().unwrap();
    assert!(a.on_disk_freshness().is_some());

    let mut b = SyncedVault::open(&path, Uuid::from_u128(0xB), Arc::new(NoopHooks)).unwrap();
    b.unlock(&pw()).unwrap();
    let now_ms = now_secs() * 1000;
    b.edit(|vault| vault.rotate_vault_key(&pw(), now_ms))
        .unwrap()
        .unwrap();
    b.save().unwrap();
    drop(b);

    a.simulate_signal_overflow_for_tests();
    a.poll();
    assert_eq!(a.on_disk_freshness(), None);
    a.unlock(&pw()).unwrap(); // re-verifies and adopts the rotated file
    assert!(a.on_disk_freshness().is_some());
}
