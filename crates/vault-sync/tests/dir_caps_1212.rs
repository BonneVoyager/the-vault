//! 03 §2: "Each directory pass on the save path (`backups/`, `attachments/`, the quarantine
//! folder, the stale-tmp scan) reads at most 10,000 entries ... a partial listing never deletes
//! more than a full one would." The backups folder and a conflict package's `attachments/` are
//! pinned elsewhere; this file pins the three save-path passes that were not: the
//! `attachments/` orphan scan, the quarantine (`attachments/orphaned/`) pass and the package
//! folder's stale-tmp scan. Each plants more than 10,000 entries (some of them decoys that a
//! full listing would keep too), runs one pass through a save and checks that the save
//! completes, the pass stopped at the cap with one warning, and nothing was moved or deleted
//! that a full listing would have kept.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tempfile::TempDir;
use vault_core::attachment::blob_file_name;
use vault_core::{Item, KdfParams, SecretString, Uuid};
use vault_sync::{
    NoopHooks, ORPHAN_GRACE, QUARANTINE_DIR_NAME, QUARANTINE_GRACE, STALE_TMP_GRACE, SyncedVault,
    VAULT_FILE_NAME,
};

const NOW: u64 = 1_700_000_000_000;
const DEV_A: Uuid = Uuid::from_u128(0xA);
const CAP: usize = 10_000;
const PLANTED: usize = 10_100;
const HOUR: Duration = Duration::from_secs(60 * 60);

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".to_owned())
}

fn setup() -> (TempDir, PathBuf, SyncedVault, Uuid) {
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
    v.set_backups_dir(Some(dir.path().join("local")));
    let item = v
        .edit(|u| u.insert(Item::new("mail", Uuid::nil(), NOW), NOW))
        .unwrap();
    v.save().unwrap();
    (dir, path, v, item)
}

/// Make the vault dirty and save, so the save-path passes run.
fn save_again(v: &mut SyncedVault, item: Uuid, n: u64) {
    v.edit(|u| u.update(item, NOW + n, |i| i.title = format!("t{n}")))
        .unwrap()
        .unwrap();
    v.save().unwrap();
}

/// Collects the WARN events of this thread as `field=value ` strings.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Warnings {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        if *event.metadata().level() != tracing::Level::WARN {
            return;
        }
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, f: &tracing::field::Field, v: &dyn std::fmt::Debug) {
                let _ = write!(self.0, "{}={v:?} ", f.name());
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        self.0.lock().unwrap().push(text.0);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Run `f` and return the warnings that name `dir` and say the pass stopped at the cap.
fn cap_warnings(dir: &Path, f: impl FnOnce()) -> Vec<String> {
    let sink = Warnings::default();
    tracing::subscriber::with_default(sink.clone(), f);
    let all = sink.0.lock().unwrap().clone();
    let dir = dir.display().to_string();
    all.into_iter()
        .filter(|w| w.contains("more entries than one pass reads") && w.contains(&dir))
        .collect()
}

fn names(dir: &Path) -> Vec<String> {
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

fn blob(n: usize) -> String {
    blob_file_name(Uuid::from_u128(0x1000 + n as u128))
}

fn plant(dir: &Path, name: &str) {
    fs::write(dir.join(name), b"x").unwrap();
}

/// The `attachments/` scan (orphans to quarantine, stale blob tmps) stops at 10,000 entries:
/// it moves or deletes at most that many, only unreferenced `<id>.bin` and stale tmp names, and
/// leaves every decoy and the referenced blob.
#[test]
fn attachments_orphan_scan_stops_at_the_cap_and_keeps_what_a_full_listing_keeps() {
    let started = Instant::now();
    let (_dir, _path, mut v, item) = setup();
    let kept = v
        .add_attachment(item, "kept.bin", &b"kept"[..], 4, NOW + 1)
        .unwrap();
    v.save().unwrap();
    let adir = v.attachments_dir();
    for n in 0..PLANTED {
        plant(&adir, &blob(n));
    }
    let tmps: Vec<String> = (0..50)
        .map(|n| format!(".{}.tmp-{n:08x}", blob(PLANTED + n)))
        .collect();
    for t in &tmps {
        plant(&adir, t);
    }
    let decoys = [
        "notes.txt".to_owned(),
        blob_file_name(Uuid::from_u128(0x9999)).to_uppercase(),
    ];
    for d in &decoys {
        plant(&adir, d);
    }

    v.set_prune_clock_offset_for_tests(ORPHAN_GRACE + HOUR);
    let warnings = cap_warnings(&adir, || save_again(&mut v, item, 2));

    assert_eq!(
        warnings.len(),
        1,
        "one cap warning for the pass: {warnings:?}"
    );
    assert!(warnings[0].contains(&format!("cap={CAP}")), "{warnings:?}");
    let q = names(&adir.join(QUARANTINE_DIR_NAME));
    let left = names(&adir);
    let tmps_left = tmps.iter().filter(|t| left.contains(t)).count();
    let tmps_gone = tmps.len() - tmps_left;
    // Only unreferenced blob names were moved.
    assert!(q.iter().all(|n| *n != blob_file_name(kept)));
    assert!(
        q.iter().all(|n| (0..PLANTED).any(|i| *n == blob(i))),
        "unexpected name in quarantine"
    );
    assert!(q.len() + tmps_gone <= CAP, "{} + {tmps_gone}", q.len());
    assert!(
        q.len() + tmps_gone >= CAP - 10,
        "the pass did its work: {}",
        q.len()
    );
    // What stayed: the rest of the planted orphans, every decoy, the referenced blob.
    let orphans_left = left
        .iter()
        .filter(|n| (0..PLANTED).any(|i| **n == blob(i)))
        .count();
    assert_eq!(
        orphans_left + q.len(),
        PLANTED,
        "nothing lost or duplicated"
    );
    assert!(
        orphans_left >= PLANTED + 50 + 3 - CAP - 1,
        "{orphans_left} left"
    );
    for d in &decoys {
        assert!(left.contains(d), "decoy {d} was touched");
    }
    assert!(left.contains(&blob_file_name(kept)));
    assert!(adir.join(blob_file_name(kept)).exists());
    eprintln!("attachments scan: {:?}", started.elapsed());
}

/// The quarantine pass (expiry of copies older than 30 days) stops at 10,000 entries: it
/// deletes only expirable `<id>.bin[.n]` copies, at most that many, and leaves the decoys.
#[test]
fn quarantine_pass_stops_at_the_cap_and_deletes_only_what_a_full_listing_would() {
    let started = Instant::now();
    let (_dir, _path, mut v, item) = setup();
    let qdir = v.attachments_dir().join(QUARANTINE_DIR_NAME);
    fs::create_dir_all(&qdir).unwrap();
    for n in 0..PLANTED {
        plant(&qdir, &blob(n));
    }
    // Names the pass never deletes, whatever the listing: foreign names, a copy number past
    // the limit, a directory.
    let decoys = [
        "notes.txt".to_owned(),
        format!("{}.99", blob(3)),
        format!("{}.0", blob(4)),
    ];
    for d in &decoys {
        plant(&qdir, d);
    }
    fs::create_dir(qdir.join("subdir")).unwrap();

    v.set_prune_clock_offset_for_tests(QUARANTINE_GRACE + HOUR);
    let warnings = cap_warnings(&qdir, || save_again(&mut v, item, 2));

    assert_eq!(
        warnings.len(),
        1,
        "one cap warning for the pass: {warnings:?}"
    );
    assert!(warnings[0].contains(&format!("cap={CAP}")), "{warnings:?}");
    let left = names(&qdir);
    let planted_left = left
        .iter()
        .filter(|n| (0..PLANTED).any(|i| **n == blob(i)))
        .count();
    let deleted = PLANTED - planted_left;
    assert!(deleted <= CAP, "{deleted} deleted");
    assert!(deleted >= CAP - 10, "the pass did its work: {deleted}");
    assert!(planted_left >= PLANTED - CAP, "{planted_left} left");
    for d in &decoys {
        assert!(left.contains(d), "decoy {d} was touched");
    }
    assert!(qdir.join("subdir").is_dir());
    eprintln!("quarantine pass: {:?}", started.elapsed());
}

/// The stale-tmp scan of the package folder (`.vault.bin.tmp-<8 hex>`) stops at 10,000 entries:
/// it deletes at most that many stale tmp names and leaves vault.bin, the lock, lookalikes and
/// everything else.
#[test]
fn stale_tmp_scan_stops_at_the_cap_and_deletes_only_what_a_full_listing_would() {
    let started = Instant::now();
    let (_dir, path, mut v, item) = setup();
    let tmp = |n: usize| format!(".{VAULT_FILE_NAME}.tmp-{n:08x}");
    for n in 0..PLANTED {
        plant(&path, &tmp(n));
    }
    let decoys = [
        format!(".{VAULT_FILE_NAME}.tmp"),
        format!(".{VAULT_FILE_NAME}.tmp-xyz"),
        format!(".{VAULT_FILE_NAME}.tmp-{:09x}", 1),
        "notes.txt".to_owned(),
    ];
    for d in &decoys {
        plant(&path, d);
    }
    let primary = fs::read(path.join(VAULT_FILE_NAME)).unwrap();

    v.set_prune_clock_offset_for_tests(STALE_TMP_GRACE + HOUR);
    let warnings = cap_warnings(&path, || save_again(&mut v, item, 2));

    assert_eq!(
        warnings.len(),
        1,
        "one cap warning for the pass: {warnings:?}"
    );
    assert!(warnings[0].contains(&format!("cap={CAP}")), "{warnings:?}");
    let left = names(&path);
    let tmps_left = left
        .iter()
        .filter(|n| (0..PLANTED).any(|i| **n == tmp(i)))
        .count();
    let deleted = PLANTED - tmps_left;
    assert!(deleted <= CAP, "{deleted} deleted");
    assert!(deleted >= CAP - 20, "the pass did its work: {deleted}");
    assert!(tmps_left >= PLANTED - CAP, "{tmps_left} left");
    for d in decoys
        .iter()
        .map(String::as_str)
        .chain([VAULT_FILE_NAME, ".lock"])
    {
        assert!(left.iter().any(|n| n == d), "{d} was touched");
    }
    assert_ne!(
        fs::read(path.join(VAULT_FILE_NAME)).unwrap(),
        primary,
        "saved"
    );
    eprintln!("stale tmp scan: {:?}", started.elapsed());
}
