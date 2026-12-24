//! Snapshots and retention (03 §1, §4).
//!
//! Backups live on this Mac, outside the synced package (owner decision 2026-12-01): in
//! `<backups root>/<vault id>/` as `<name>-<YYYY-MM-DDTHH-MM-SSZ>.vault.bin` (UTC), copies of
//! the package's `vault.bin`. Two snapshots in the same second get `-2`, `-3`, ... before
//! `.vault.bin`; Unsaved copies carry `-unsaved` after the stamp. The folder is keyed by vault
//! id, so names are read from the end and any vault name is accepted (a renamed package keeps
//! its backups). Any other entry there is ignored and never deleted.
//!
//! The package's old `backups/` directory (builds before 2026-12-01) is never read.
//!
//! Names are not trusted (security review 2026-11-26, L-04): a listed file counts as one of
//! ours only after its fixed-size prefix and plaintext header read as a vault with this vault's
//! id ([`BackupInfo::validated`]). Only validated snapshots take a retention slot or satisfy
//! the hourly rule; unvalidated ones are listed after every validated entry and never deleted.

use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use vault_core::format::{FORMAT_VERSION, Header, MAGIC, MIN_FORMAT_VERSION, PREFIX_LEN};
use vault_core::{LockedVault, UnlockedVault, Uuid};

use crate::atomic::{Mode, write_atomic_stat};
use crate::attachments::MAX_DIR_ENTRIES;
use crate::error::SyncError;
use crate::event::Freshness;
use crate::package::{self, ensure_dir};

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
const WEEK: u64 = 7 * DAY;

/// An automatic snapshot is taken on save only when the newest existing one is at least this
/// old, or none exists (03 §4, owner decision 2026-12-01: at most one per hour).
pub(crate) const SNAPSHOT_INTERVAL: Duration = Duration::from_secs(HOUR);

/// Retention multiplier bounds and default (03 §4 "Settings").
pub const RETENTION_MULTIPLIER_MIN: f32 = 0.5;
pub const RETENTION_MULTIPLIER_MAX: f32 = 4.0;
pub const RETENTION_MULTIPLIER_DEFAULT: f32 = 1.0;

/// Length of `YYYY-MM-DDTHH-MM-SSZ`.
const STAMP_LEN: usize = 20;
/// Extension of a snapshot file (a copy of the package's `vault.bin`).
const SNAPSHOT_EXT: &str = ".vault.bin";
/// Most snapshots the hourly check validates per save before it takes a snapshot anyway.
const NEWEST_PROBES: usize = 64;
/// Longest plaintext header the validation reads. Measured 2026-11-27: 324 bytes with one
/// password slot, about 140 more per slot, so this allows over 100 slots.
const MAX_HEADER_LEN: usize = 16 * 1024;
/// Bytes one retention pass may read to fully authenticate bucket winners: the cost of eight
/// authentications at the 64 MiB read cap. Results are cached, so later passes only pay for
/// new or changed files.
pub(crate) const AUTH_BUDGET: u64 = 8 * crate::synced::MAX_VAULT_FILE_SIZE;

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static BUDGET_OVERRIDE: std::cell::Cell<Option<u64>> = const { std::cell::Cell::new(None) };
}

/// Tests only: use `bytes` instead of [`AUTH_BUDGET`] for retention passes on this thread
/// (`None` restores it).
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub fn set_retention_budget_for_tests(bytes: Option<u64>) {
    BUDGET_OVERRIDE.with(|b| b.set(bytes));
}

/// [`AUTH_BUDGET`], or the test override.
fn retention_budget() -> u64 {
    #[cfg(any(test, feature = "test-support"))]
    if let Some(b) = BUDGET_OVERRIDE.with(std::cell::Cell::get) {
        return b;
    }
    AUTH_BUDGET
}
/// Most Unsaved copies per location the covering check finds authentic and compares before it
/// writes a new copy (L-34). Copies that do not authenticate are skipped without counting,
/// bounded by [`NEWEST_PROBES`] reads and the [`AUTH_BUDGET`] bytes of the pass.
pub(crate) const COVER_PROBES: usize = 8;

/// One entry in the backups directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    /// The `.vault.bin` file (pass it to `restore_from`).
    pub path: PathBuf,
    /// Parsed from the file name (second precision), not from filesystem metadata.
    pub taken_at: SystemTime,
    /// File size.
    pub size: u64,
    /// Orders files that share a `taken_at` second: the `-N` file-name suffix for snapshots
    /// (1 when absent).
    pub seq: u32,
    /// Parsed from the file name, like `taken_at`.
    pub kind: BackupKind,
    /// The file starts with a vault header of a supported version carrying this vault's id
    /// (L-04). `false` for anything else: such an entry is shown as unknown, never deleted by
    /// retention, never counted as a snapshot.
    /// This checks provenance, not age: an authentic older copy under a newer name passes.
    pub validated: bool,
}

/// What a file in the backups directory holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupKind {
    /// `<name>-<timestamp>[-N].vault.bin`: bytes that were on disk (03 §4).
    Snapshot,
    /// `<name>-<timestamp>-unsaved[-N].vault.bin`: state that would otherwise be lost and is never
    /// pruned. Either the in-memory vault, preserved when it locked while saving was
    /// impossible (opens with that session's password), or the raw bytes of an unparseable
    /// primary, kept before `restore_from` replaced it (may not open at all).
    Unsaved,
}

impl BackupInfo {
    /// Validated entries first, then newest first.
    pub(crate) fn order_key(&self) -> Reverse<(bool, SystemTime, u32)> {
        Reverse((self.validated, self.taken_at, self.seq))
    }
}

/// Clamp to `0.5..=4.0`; NaN becomes the default.
pub(crate) fn clamp_multiplier(m: f32) -> f32 {
    if m.is_nan() {
        RETENTION_MULTIPLIER_DEFAULT
    } else {
        m.clamp(RETENTION_MULTIPLIER_MIN, RETENTION_MULTIPLIER_MAX)
    }
}

// ---------------------------------------------------------------------------------------------
// Timestamps

/// Whole seconds since the epoch, floored (so pre-1970 instants stay monotonic).
fn unix_secs(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => {
            let d = e.duration();
            -(d.as_secs() as i64) - i64::from(d.subsec_nanos() > 0)
        }
    }
}

fn from_unix_secs(s: i64) -> SystemTime {
    if s >= 0 {
        UNIX_EPOCH + Duration::from_secs(s as u64)
    } else {
        UNIX_EPOCH - Duration::from_secs(s.unsigned_abs())
    }
}

/// Days since 1970-01-01 to proleptic Gregorian `(year, month, day)` (H. Hinnant's algorithm).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// Inverse of [`civil_from_days`].
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(m);
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `YYYY-MM-DDTHH-MM-SSZ` in UTC, sub-seconds dropped. Lexicographic order equals time order
/// for years 0000-9999.
pub(crate) fn format_stamp(t: SystemTime) -> String {
    let secs = unix_secs(t);
    let (y, mo, d) = civil_from_days(secs.div_euclid(DAY as i64));
    let sod = secs.rem_euclid(DAY as i64);
    let (h, mi, s) = (sod / 3600, sod % 3600 / 60, sod % 60);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}-{mi:02}-{s:02}Z")
}

/// Inverse of [`format_stamp`]; `None` unless `s` is exactly a valid stamp.
pub(crate) fn parse_stamp(s: &str) -> Option<SystemTime> {
    let b = s.as_bytes();
    if b.len() != STAMP_LEN {
        return None;
    }
    for (i, &c) in b.iter().enumerate() {
        let ok = match i {
            4 | 7 | 13 | 16 => c == b'-',
            10 => c == b'T',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        };
        if !ok {
            return None;
        }
    }
    let num = |r: std::ops::Range<usize>| s[r].parse::<u32>().ok();
    let (y, mo, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (h, mi, sec) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if !(1..=12).contains(&mo) || d == 0 || h > 23 || mi > 59 || sec > 59 {
        return None;
    }
    let days = days_from_civil(i64::from(y), mo, d);
    // Rejects day-of-month overflow such as 02-30, which days_from_civil silently normalises.
    if civil_from_days(days) != (i64::from(y), mo, d) {
        return None;
    }
    let secs = days * DAY as i64 + i64::from(h * 3600 + mi * 60 + sec);
    Some(from_unix_secs(secs))
}

// ---------------------------------------------------------------------------------------------
// Names and paths

const UNSAVED_TAG: &str = "-unsaved";
/// Highest same-second `-N` suffix [`write_snapshot`] tries.
const MAX_SEQ: u32 = 1000;
/// Length of the longest `-N` suffix, `-1000`.
const MAX_SEQ_LEN: usize = 5;
/// Longest file name, in bytes, any volume the backups may live on accepts (APFS measured
/// 2026-12-04: 255 UTF-16 units, which a 255-byte UTF-8 name never exceeds).
pub(crate) const NAME_MAX: usize = 255;
/// Longest name part of a backup file name, in bytes: room for the longest tail
/// (`-<stamp>-unsaved-1000.vault.bin`, 44 bytes) and the hidden temp name the atomic writer
/// uses meanwhile (`.<file name>.tmp-<8 hex>`, 14 more): 197.
const MAX_NAME_PART: usize = NAME_MAX
    - crate::atomic::TMP_NAME_OVERHEAD
    - (1 + STAMP_LEN + UNSAVED_TAG.len() + MAX_SEQ_LEN + SNAPSHOT_EXT.len());
/// Name part used when the package name leaves nothing (only possible when the cut removes a
/// single combining sequence longer than [`MAX_NAME_PART`]).
const FALLBACK_NAME: &str = "vault";

/// The package name as used in backup file names: at most [`MAX_NAME_PART`] bytes, cut on a
/// character boundary and never inside a combining sequence (a base character goes with its
/// marks), [`FALLBACK_NAME`] if nothing is left. Listing reads names from the end, so a cut
/// name lists, restores and prunes like any other; it need not be unique (the folder is keyed
/// by vault id).
fn name_part(name: &str) -> &str {
    if name.len() <= MAX_NAME_PART {
        return if name.is_empty() { FALLBACK_NAME } else { name };
    }
    let mut end = MAX_NAME_PART;
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    while name[end..]
        .chars()
        .next()
        .is_some_and(unicode_normalization::char::is_combining_mark)
    {
        end = name[..end].char_indices().next_back().map_or(0, |(i, _)| i);
    }
    if end == 0 {
        FALLBACK_NAME
    } else {
        &name[..end]
    }
}

fn snapshot_file_name(name: &str, stamp: &str, kind: BackupKind, seq: u32) -> String {
    let tag = if kind == BackupKind::Unsaved {
        UNSAVED_TAG
    } else {
        ""
    };
    tagged_file_name(name, stamp, tag, seq)
}

/// `<name part>-<stamp><tag>[-N].vault.bin`.
fn tagged_file_name(name: &str, stamp: &str, tag: &str, seq: u32) -> String {
    let name = name_part(name);
    if seq <= 1 {
        format!("{name}-{stamp}{tag}{SNAPSHOT_EXT}")
    } else {
        format!("{name}-{stamp}{tag}-{seq}{SNAPSHOT_EXT}")
    }
}

/// `(taken_at, same-second sequence, kind)` of a backup named
/// `<any name>-<stamp>[-unsaved][-N].vault.bin`, `None` for anything else. Read from the end:
/// the folder is keyed by vault id, so a copy written under an earlier package name still
/// lists. Compared in NFC.
fn parse_backup_name(file: &str) -> Option<(SystemTime, u32, BackupKind)> {
    let file = package::nfc(file);
    let rest = file.strip_suffix(SNAPSHOT_EXT)?;
    // A stamp ends in `Z`, so a trailing all-digit segment can only be the `-N` suffix.
    let (rest, seq) = match rest.rsplit_once('-') {
        Some((head, n)) if !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) => {
            (head, n.parse().ok()?)
        }
        _ => (rest, 1),
    };
    let (rest, kind) = match rest.strip_suffix(UNSAVED_TAG) {
        Some(r) => (r, BackupKind::Unsaved),
        None => (rest, BackupKind::Snapshot),
    };
    let split = rest.len().checked_sub(STAMP_LEN)?;
    let name = rest.get(..split)?.strip_suffix('-')?;
    if name.is_empty() {
        return None;
    }
    Some((parse_stamp(rest.get(split..)?)?, seq, kind))
}

// ---------------------------------------------------------------------------------------------
// Retention

/// Split `infos` into `(keep, delete)` per 03 §4, both newest first.
///
/// Tiers are by age (`now - taken_at`), each scaled by `multiplier` (clamped to 0.5-4.0):
/// everything younger than 24 h; the newest per UTC calendar day younger than 30 d; the
/// newest per Monday-based UTC week younger than 12 w; the newest per UTC calendar month
/// beyond that, for the newest `round(36 × multiplier)` months. Calendar buckets (rather than
/// buckets relative to `now`) keep the decision stable from one run to the next. Each tier
/// buckets only its own files. The newest snapshot is always kept. Future-dated files count
/// as age zero.
///
/// Only validated [`BackupKind::Snapshot`] files rotate. [`BackupKind::Unsaved`] files
/// (possibly the only copy of edits that could not be saved) are always kept; they are
/// user-managed, with no automatic pruning or cap. Unvalidated files are kept too and take no slot, so a planted
/// name can never displace a validated snapshot (L-04).
pub fn retain(
    infos: &[BackupInfo],
    now: SystemTime,
    multiplier: f32,
) -> (Vec<BackupInfo>, Vec<BackupInfo>) {
    let mut sorted: Vec<&BackupInfo> = infos.iter().collect();
    sorted.sort_by_key(|a| a.order_key());
    let (user_managed, snapshots): (Vec<&BackupInfo>, Vec<&BackupInfo>) = sorted
        .into_iter()
        .partition(|i| i.kind != BackupKind::Snapshot || !i.validated);
    let mut keep: Vec<BackupInfo> = user_managed.into_iter().cloned().collect();
    let mut delete = Vec::new();
    for (info, fate) in snapshots.iter().zip(decide(&snapshots, now, multiplier)) {
        match fate {
            Fate::Keep => keep.push((*info).clone()),
            Fate::Delete(_) => delete.push((*info).clone()),
        }
    }
    keep.sort_by_key(BackupInfo::order_key);
    (keep, delete)
}

/// [`retain`]'s decision for one validated snapshot.
enum Fate {
    Keep,
    /// Deleted because the snapshots at these indices hold its bucket (one) or the monthly cap
    /// (all monthly keepers).
    Delete(Vec<usize>),
}

/// Claim `bucket` for snapshot `i`, or lose to its holder.
fn take(map: &mut HashMap<i64, usize>, bucket: i64, i: usize) -> Fate {
    match map.get(&bucket) {
        Some(&w) => Fate::Delete(vec![w]),
        None => {
            map.insert(bucket, i);
            Fate::Keep
        }
    }
}

/// The 03 §4 tiers over `snapshots` (validated `Snapshot`s, sorted by [`BackupInfo::order_key`]).
fn decide(snapshots: &[&BackupInfo], now: SystemTime, multiplier: f32) -> Vec<Fate> {
    let m = f64::from(clamp_multiplier(multiplier));
    let recent = DAY as f64 * m;
    let daily = 30.0 * DAY as f64 * m;
    let weekly = 12.0 * WEEK as f64 * m;
    let month_cap = (36.0 * m).round() as usize;
    // Bucket -> index of the snapshot holding it.
    let (mut days, mut weeks, mut months) = (HashMap::new(), HashMap::new(), HashMap::new());
    let mut fates = Vec::with_capacity(snapshots.len());
    for (i, info) in snapshots.iter().enumerate() {
        let age = now
            .duration_since(info.taken_at)
            .map_or(0.0, |d| d.as_secs_f64());
        let day = unix_secs(info.taken_at).div_euclid(DAY as i64);
        let fate = if age < recent {
            Fate::Keep
        } else if age < daily {
            take(&mut days, day, i)
        } else if age < weekly {
            // 1970-01-01 was a Thursday; +3 makes buckets start on Monday.
            take(&mut weeks, (day + 3).div_euclid(7), i)
        } else {
            let (y, mo, _) = civil_from_days(day);
            let month = y * 12 + i64::from(mo);
            if !months.contains_key(&month) && months.len() >= month_cap {
                Fate::Delete(months.values().copied().collect())
            } else {
                take(&mut months, month, i)
            }
        };
        // The newest snapshot is always kept.
        fates.push(if i == 0 { Fate::Keep } else { fate });
    }
    fates
}

// ---------------------------------------------------------------------------------------------
// Files

/// Identity of a checked file: any change of length, mtime, ctime or inode re-checks it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FileStamp {
    pub(crate) len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    pub(crate) dev: u64,
    pub(crate) ino: u64,
}

impl FileStamp {
    /// The stamp of the regular file at `path` (an `lstat`: `None` for a symlink, anything
    /// that is not a regular file, or no file).
    pub(crate) fn of(path: &Path) -> Option<Self> {
        let m = fs::symlink_metadata(path).ok()?;
        m.is_file().then(|| Self {
            len: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
            dev: m.dev(),
            ino: m.ino(),
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Failed the header check.
    Unknown,
    /// The header is a supported vault header with our id; not authenticated (yet).
    Header,
    /// Header check passed and every record authenticated under the current vault key.
    Authentic,
    /// Header check passed but full authentication under the current key failed: a forged
    /// body, or a snapshot sealed under a since-rotated key. Still listed as validated; never
    /// trusted to displace another snapshot.
    NotAuthentic,
}

/// The [`Freshness`] read from a checked file's plaintext (L-30), for the stamp it is cached
/// under. Authenticated when the verdict is [`Verdict::Authentic`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fresh {
    Unread,
    Read(Freshness),
    /// The file did not parse as a vault file.
    Unreadable,
}

#[derive(Debug, Clone, Copy)]
struct Seen {
    stamp: FileStamp,
    verdict: Verdict,
    fresh: Fresh,
}

/// Per-session memo of backup checks (L-04/L-06), keyed by the checked file's path and
/// [`FileStamp`]: a listing or retention pass re-reads only new or changed files. Pruned to
/// the entries of the latest full listing, so bounded by the directory cap.
#[derive(Debug, Default)]
pub(crate) struct Checks {
    seen: HashMap<PathBuf, Seen>,
    /// The newest snapshot this session wrote: path, stamp right after the write, `taken_at`
    /// (L-27). Counts for the hourly rule while the file keeps that stamp.
    own_newest: Option<(PathBuf, FileStamp, SystemTime)>,
    /// Header reads, full authentications and plaintext freshness reads done so far (test
    /// observability).
    pub(crate) header_reads: usize,
    pub(crate) authentications: usize,
    pub(crate) freshness_reads: usize,
    /// The latest listing of `backups/` (a `backups()` call, a retention pass, a covering
    /// check or a delete) stopped at [`MAX_DIR_ENTRIES`] (L-32).
    pub(crate) truncated: bool,
    /// A truncated listing was already reported this session (reset by lock and unlock).
    pub(crate) truncation_noted: bool,
    /// Truncation reports made so far (test observability).
    pub(crate) truncation_notices: usize,
    /// `local_state_tag` of the vault key the authentication verdicts were reached under.
    key_tag: Option<[u8; 32]>,
    /// The snapshot this handle took at unlock (first snapshot, owner decision 2026-12-05):
    /// it never counts for the hourly rule, so the first save after it still takes its own
    /// snapshot, as without the feature (bug-hunt ledger hs15). For this handle only: after a
    /// restart the file is an ordinary snapshot.
    hourly_exempt: Option<PathBuf>,
}

impl Checks {
    /// Authentication verdicts hold only for the key they were reached under (L-50): when the
    /// session's key is another one (a key replacement here or adopted from another Mac), they
    /// are forgotten (header verdicts and plaintext reads stay), and so is the own newest
    /// snapshot of the hourly rule.
    pub(crate) fn for_key(&mut self, tag: [u8; 32]) {
        if self.key_tag == Some(tag) {
            return;
        }
        for seen in self.seen.values_mut() {
            if matches!(seen.verdict, Verdict::Authentic | Verdict::NotAuthentic) {
                seen.verdict = Verdict::Header;
                seen.fresh = Fresh::Unread;
            }
        }
        // A snapshot this session wrote under the previous key no longer counts for the
        // hourly rule (the first key seen keeps it: it was written under that key).
        if self.key_tag.is_some() {
            self.own_newest = None;
        }
        self.key_tag = Some(tag);
    }

    /// Record a backup file this session has just written (L-27): it counts as validated
    /// (header check passed) for as long as it keeps its current stamp, even if its header is
    /// longer than [`MAX_HEADER_LEN`]; a [`BackupKind::Snapshot`] also becomes the newest own
    /// snapshot for the hourly rule. A file that cannot be stat'ed is not recorded.
    /// A file we wrote that holds another vault's bytes (a foreign primary kept before a
    /// restore replaced it): never listed as validated, whatever `wrote` recorded.
    pub(crate) fn distrust(&mut self, path: &Path) {
        if let Some(stamp) = FileStamp::of(path) {
            let seen = Seen {
                stamp,
                verdict: Verdict::Unknown,
                fresh: Fresh::Unread,
            };
            self.seen.insert(path.to_owned(), seen);
        }
    }

    /// `path` (just written by the first-snapshot path) is not counted by the hourly rule:
    /// neither as this session's newest own snapshot nor from the listing.
    pub(crate) fn exempt_from_hourly(&mut self, path: &Path) {
        if self.own_newest.as_ref().is_some_and(|(p, _, _)| p == path) {
            self.own_newest = None;
        }
        self.hourly_exempt = Some(path.to_owned());
    }

    pub(crate) fn wrote(&mut self, path: &Path, taken_at: SystemTime, kind: BackupKind) {
        let Some(stamp) = FileStamp::of(path) else {
            return;
        };
        let seen = Seen {
            stamp,
            verdict: Verdict::Header,
            fresh: Fresh::Unread,
        };
        self.seen.insert(path.to_owned(), seen);
        if kind == BackupKind::Snapshot
            && self
                .own_newest
                .as_ref()
                .is_none_or(|(_, _, t)| taken_at >= *t)
        {
            self.own_newest = Some((path.to_owned(), stamp, taken_at));
        }
    }
}

/// Full authentication of a backup's bytes under the unlocked vault key: the file's
/// [`Freshness`] if every record authenticates, `None` otherwise.
pub(crate) type Authenticate<'a> = &'a dyn Fn(&[u8]) -> Option<Freshness>;

/// Open a backup's bytes under the unlocked vault key (full authentication): the vault, or
/// `None` when they are another vault's or do not open (security scan 2026-12-05, finding 79).
pub(crate) type Open<'a> = &'a dyn Fn(&[u8]) -> Option<UnlockedVault>;

/// The covering test of [`Expect::find_covering`]: `None` when the bytes do not authenticate,
/// else their [`Freshness`] and whether they already hold the state to preserve.
pub(crate) type Covers<'a> = &'a dyn Fn(&[u8]) -> Option<(Freshness, bool)>;

/// Clock skew a holder's stamps may show past the time in its own name (L-30).
pub(crate) const NAME_SKEW: Duration = Duration::from_secs(DAY);

/// Whether a holder's authenticated stamps are no later than its file name's `taken_at` plus
/// [`NAME_SKEW`] (L-30): a copy of a newer file under an earlier name would otherwise hold
/// buckets it was never taken in. An absent stamp passes.
pub(crate) fn within_name(holder: &Freshness, taken_at: SystemTime) -> bool {
    let limit = u64::try_from(unix_secs(taken_at + NAME_SKEW))
        .unwrap_or(0)
        .saturating_mul(1000)
        .saturating_add(999);
    [holder.max_item_modified_at, holder.slots_modified_at]
        .iter()
        .all(|s| s.is_none_or(|ms| ms <= limit))
}

/// Whether `holder`'s content is not older than `loser`'s (L-30): at least as new on every
/// [`Freshness`] field, with an absent stamp older than any present one. Anything else
/// (older on one field, newer on another) counts as older, so the loser is kept.
pub(crate) fn not_older(holder: &Freshness, loser: &Freshness) -> bool {
    holder.max_item_modified_at >= loser.max_item_modified_at
        && holder.slots_modified_at >= loser.slots_modified_at
        && holder.item_count >= loser.item_count
}

/// What a backup must be to count as one of ours (L-04): a vault with this id, read only if
/// it is local.
pub(crate) struct Expect<'a> {
    pub vault_id: Uuid,
    pub checks: &'a Mutex<Checks>,
    /// Full authentication of a file's bytes under the unlocked vault key; `None` while
    /// locked, when retention deletes nothing.
    pub authenticate: Option<Authenticate<'a>>,
    /// Opening a file's bytes under the unlocked vault key, for the retention content test
    /// ([`holds_everything`]); `None` while locked.
    pub open: Option<Open<'a>>,
}

impl Expect<'_> {
    fn checks(&self) -> std::sync::MutexGuard<'_, Checks> {
        self.checks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cached verdict for `path` if its stamp is unchanged, and the current stamp.
    /// `None` stamp: not a regular file. The folder is local: no cloud hooks are asked.
    fn cached(&self, path: &Path) -> (Option<FileStamp>, Option<Seen>) {
        let stamp = FileStamp::of(path);
        let seen = stamp.and_then(|st| {
            self.checks()
                .seen
                .get(path)
                .and_then(|s| (s.stamp == st).then_some(*s))
        });
        (stamp, seen)
    }

    fn record(&self, path: PathBuf, stamp: FileStamp, verdict: Verdict, fresh: Fresh) {
        let seen = Seen {
            stamp,
            verdict,
            fresh,
        };
        self.checks().seen.insert(path, seen);
    }

    /// The newest snapshot this session wrote, if it still has the stamp it was written with
    /// and is not dated after `now` (L-27).
    fn own_newest(&self, now: SystemTime) -> Option<SystemTime> {
        let (path, stamp, taken_at) = self.checks().own_newest.clone()?;
        (taken_at <= now && FileStamp::of(&path) == Some(stamp)).then_some(taken_at)
    }

    /// Whether `info` passes the header check (cached): its 10-byte prefix and plaintext
    /// header read as a supported vault with our id. No decryption, no download.
    fn admits(&self, info: &BackupInfo) -> bool {
        let path = info.path.clone();
        let (Some(stamp), cached) = self.cached(&path) else {
            return false;
        };
        if let Some(seen) = cached {
            return seen.verdict != Verdict::Unknown;
        }
        self.checks().header_reads += 1;
        let ok = header_matches(&path, self.vault_id);
        let verdict = if ok {
            Verdict::Header
        } else {
            Verdict::Unknown
        };
        self.record(path, stamp, verdict, Fresh::Unread);
        ok
    }

    /// Fully authenticate `info` (cached): its authenticated [`Freshness`], or `None` when it
    /// does not authenticate or cannot be checked now (locked, or the pass's byte `budget`
    /// would be exceeded).
    fn authentic(&self, info: &BackupInfo, budget: &mut u64) -> Option<Freshness> {
        let path = info.path.clone();
        let (Some(stamp), cached) = self.cached(&path) else {
            return None;
        };
        match cached.map(|s| (s.verdict, s.fresh)) {
            Some((Verdict::Authentic, Fresh::Read(f))) => return Some(f),
            Some((Verdict::Unknown | Verdict::NotAuthentic, _)) => return None,
            _ => {}
        }
        let auth = self.authenticate?;
        *budget = budget.checked_sub(stamp.len)?;
        self.checks().authentications += 1;
        let fresh = crate::synced::read_package_entry_capped(&path)
            .ok()
            .and_then(|b| auth(&b))
            .filter(|_| FileStamp::of(&path) == Some(stamp));
        match fresh {
            Some(f) => self.record(path, stamp, Verdict::Authentic, Fresh::Read(f)),
            None => self.record(path, stamp, Verdict::NotAuthentic, Fresh::Unread),
        }
        fresh
    }

    /// The [`Freshness`] in `info`'s plaintext (cached; not authenticated unless `info` is),
    /// or `None` when it does not parse or cannot be read now (the pass's byte `budget`
    /// would be exceeded). Used only for a snapshot about to be deleted (L-30): a forged
    /// value can only make it look newer, and so kept.
    fn plain_freshness(&self, info: &BackupInfo, budget: &mut u64) -> Option<Freshness> {
        let path = info.path.clone();
        let (Some(stamp), cached) = self.cached(&path) else {
            return None;
        };
        let verdict = match cached {
            Some(Seen {
                fresh: Fresh::Read(f),
                ..
            }) => return Some(f),
            Some(Seen {
                fresh: Fresh::Unreadable,
                ..
            }) => return None,
            Some(s) => s.verdict,
            None => Verdict::Header,
        };
        *budget = budget.checked_sub(stamp.len)?;
        self.checks().freshness_reads += 1;
        let fresh = crate::synced::read_package_entry_capped(&path)
            .ok()
            .and_then(|b| LockedVault::parse(&b).ok())
            .filter(|l| l.vault_id() == self.vault_id && FileStamp::of(&path) == Some(stamp))
            .map(|l| Freshness::of(&l));
        let state = fresh.map_or(Fresh::Unreadable, Fresh::Read);
        self.record(path, stamp, verdict, state);
        fresh
    }

    /// `info` opened under the current vault key (finding 79): an [`Verdict::Authentic`]
    /// snapshot whose file is unchanged since it authenticated. `None` when it is not, cannot
    /// be read or opened, or the pass's byte `budget` would be exceeded. Counted as a freshness
    /// read.
    fn content(&self, info: &BackupInfo, budget: &mut u64) -> Option<UnlockedVault> {
        let open = self.open?;
        let (Some(stamp), Some(seen)) = self.cached(&info.path) else {
            return None;
        };
        if seen.verdict != Verdict::Authentic {
            return None;
        }
        *budget = budget.checked_sub(stamp.len)?;
        self.checks().freshness_reads += 1;
        let bytes = crate::synced::read_package_entry_capped(&info.path).ok()?;
        if FileStamp::of(&info.path) != Some(stamp) {
            return None;
        }
        open(&bytes)
    }

    /// The first Unsaved entry of `list` (in its order: validated newest first) whose bytes
    /// `covers` reports as authentic and already holding the state to preserve (L-34). `covers`
    /// returns `None` when the bytes do not authenticate under the current key (remembered for
    /// the session and stamp, so the entry is skipped from then on; never trusted, never
    /// deleted), else the file's [`Freshness`] and whether it covers. Only header-validated,
    /// local regular files are read (an evicted copy is never downloaded); at most
    /// [`COVER_PROBES`] authentic entries are compared and [`NEWEST_PROBES`] read, all within
    /// `budget` bytes.
    pub(crate) fn find_covering(
        &self,
        list: &[BackupInfo],
        budget: &mut u64,
        covers: Covers<'_>,
    ) -> Option<PathBuf> {
        let (mut authentic, mut reads) = (0, 0);
        for info in list
            .iter()
            .filter(|b| b.kind == BackupKind::Unsaved && b.validated)
        {
            if authentic == COVER_PROBES || reads == NEWEST_PROBES {
                break;
            }
            let (Some(stamp), cached) = self.cached(&info.path) else {
                continue;
            };
            if cached.is_some_and(|s| matches!(s.verdict, Verdict::Unknown | Verdict::NotAuthentic))
            {
                continue;
            }
            let Some(rest) = budget.checked_sub(stamp.len) else {
                break;
            };
            *budget = rest;
            reads += 1;
            self.checks().authentications += 1;
            let Some(bytes) = crate::synced::read_package_entry_capped(&info.path)
                .ok()
                .filter(|_| FileStamp::of(&info.path) == Some(stamp))
            else {
                continue;
            };
            match covers(&bytes) {
                None => self.record(
                    info.path.clone(),
                    stamp,
                    Verdict::NotAuthentic,
                    Fresh::Unread,
                ),
                Some((fresh, covered)) => {
                    self.record(
                        info.path.clone(),
                        stamp,
                        Verdict::Authentic,
                        Fresh::Read(fresh),
                    );
                    authentic += 1;
                    if covered {
                        return Some(info.path.clone());
                    }
                }
            }
        }
        None
    }
}

/// Whether `holder` already holds everything `lost` holds (L-49, refined by the security
/// scan 2026-12-05 finding 79): merging `lost` into `holder` changes nothing (no item added,
/// updated or deleted, header not taken), the same test as the covering check for Unsaved
/// copies. Per field, not per item: a holder whose item carries a later stamp (a title edit
/// after a rollback) but an older password field does not hold the snapshot's password. A
/// merge that changes anything leaves `holder` altered: the caller must not reuse it. A
/// merge core refuses holds nothing: the snapshot is kept.
fn holds_everything(holder: &mut UnlockedVault, lost: &UnlockedVault) -> bool {
    holder.merge_from(lost).is_ok_and(|r| !r.changed())
}

/// The prefix and header of the file at `path` name a supported version and `vault_id`.
fn header_matches(path: &Path, vault_id: Uuid) -> bool {
    let Ok(mut file) = package::open_regular(path) else {
        return false;
    };
    let mut prefix = [0u8; PREFIX_LEN];
    if file.read_exact(&mut prefix).is_err() || prefix[..MAGIC.len()] != MAGIC {
        return false;
    }
    let version = u16::from_be_bytes([prefix[4], prefix[5]]);
    let len = u32::from_be_bytes([prefix[6], prefix[7], prefix[8], prefix[9]]) as usize;
    if !(MIN_FORMAT_VERSION..=FORMAT_VERSION).contains(&version) || len > MAX_HEADER_LEN {
        return false;
    }
    let mut header = vec![0u8; len];
    file.read_exact(&mut header).is_ok()
        && Header::from_bytes(&header, version).is_ok_and(|h| h.vault_id == vault_id)
}

/// Every snapshot and Unsaved copy in this vault's backups folder `dir`
/// (`<backups root>/<vault id>`): validated entries newest first, then the unvalidated ones
/// newest first. Checks every listed entry, or with `snapshots_only` only `Snapshot` names
/// (the rest stay unvalidated; retention never deletes them anyway). A missing folder is an
/// empty list; a symlinked one is [`SyncError::UnsafePackageDir`].
pub(crate) fn list_backups(
    dir: &Path,
    expect: &Expect,
    snapshots_only: bool,
) -> Result<Vec<BackupInfo>, SyncError> {
    list_checked(dir, expect, snapshots_only).map(|(list, _)| list)
}

/// [`list_backups`], and whether the directory listing was truncated at the cap.
fn list_checked(
    dir: &Path,
    expect: &Expect,
    snapshots_only: bool,
) -> Result<(Vec<BackupInfo>, bool), SyncError> {
    let (mut out, truncated) = scan(dir)?;
    expect.checks().truncated = truncated;
    if truncated && snapshots_only {
        // Retention skips a truncated listing; reading headers for it would be wasted.
        return Ok((out, true));
    }
    let listed: HashSet<PathBuf> = out.iter().map(|i| i.path.clone()).collect();
    expect.checks().seen.retain(|p, _| listed.contains(p));
    for info in &mut out {
        if !snapshots_only || info.kind == BackupKind::Snapshot {
            info.validated = expect.admits(info);
        }
    }
    out.sort_by_key(BackupInfo::order_key);
    Ok((out, truncated))
}

/// `taken_at` of the newest validated snapshot not dated after `now` (03 §4 hourly rule).
/// Checks at most [`NEWEST_PROBES`] candidates, newest by name first; past that only the
/// newest snapshot this session wrote counts (L-27: it counts whenever it still has the stamp
/// it was written with, whatever its header and wherever it falls in the listing). A folder
/// that cannot be listed counts only that own snapshot, so a listing error never makes every
/// save take another one.
///
/// While unlocked (`expect.authenticate` set) a candidate counts only if it authenticates
/// under the session's vault key (security review 2026-12-04 L-50: a same-id file under
/// another key in the shared folder must not satisfy the rule), within [`AUTH_BUDGET`].
pub(crate) fn newest_snapshot(dir: &Path, expect: &Expect, now: SystemTime) -> Option<SystemTime> {
    let mut budget = AUTH_BUDGET;
    let listed = match scan(dir) {
        Ok((list, _)) => list
            .iter()
            // Only past snapshots: a future-dated name (the clock was set back) must not
            // shadow the real newest. Unsaved copies are not backups of the disk.
            .filter(|b| b.kind == BackupKind::Snapshot && b.taken_at <= now)
            .filter(|b| expect.checks().hourly_exempt.as_deref() != Some(b.path.as_path()))
            .take(NEWEST_PROBES)
            .find(|b| match expect.authenticate {
                Some(_) => expect.admits(b) && expect.authentic(b, &mut budget).is_some(),
                None => expect.admits(b),
            })
            .map(|b| b.taken_at),
        Err(e) => {
            tracing::warn!(error = %e, "could not list backups");
            None
        }
    };
    listed.max(expect.own_newest(now))
}

/// Whether `dir` holds a snapshot that authenticates under the session's key (first snapshot
/// at unlock, owner decision 2026-12-05): `Some(true)` at the first one found, newest first;
/// `Some(false)` only when every header-validated snapshot was checked and none
/// authenticates (including when there are none, or the folder does not exist yet); `None`
/// (unknown, take no snapshot) when locked, when the folder cannot be listed or the listing
/// was cut at [`MAX_DIR_ENTRIES`], or when a validated candidate could not be checked within
/// [`AUTH_BUDGET`] bytes or [`NEWEST_PROBES`] candidates. Headers and verdicts come from and
/// go to the same per-session cache as retention.
pub(crate) fn authentic_snapshot_exists(dir: &Path, expect: &Expect) -> Option<bool> {
    expect.authenticate?;
    let (list, truncated) = match scan(dir) {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!(error = %e, "could not list backups");
            return None;
        }
    };
    if truncated {
        return None;
    }
    let mut budget = AUTH_BUDGET;
    let mut unknown = false;
    let mut probes = 0;
    for b in list.iter().filter(|b| b.kind == BackupKind::Snapshot) {
        if !expect.admits(b) {
            continue;
        }
        if probes == NEWEST_PROBES {
            return None;
        }
        probes += 1;
        if expect.authentic(b, &mut budget).is_some() {
            return Some(true);
        }
        // Not authentic, or not checked (budget, read error): only a verdict settles it.
        let settled = expect
            .cached(&b.path)
            .1
            .is_some_and(|seen| matches!(seen.verdict, Verdict::NotAuthentic | Verdict::Unknown));
        unknown |= !settled;
    }
    (!unknown).then_some(false)
}

/// The backup names in `dir`, all unvalidated, newest first, and whether the directory held
/// more than the [`MAX_DIR_ENTRIES`] entries read (L-06). Only regular files: symlinks and
/// directories are skipped, never followed.
fn scan(dir: &Path) -> Result<(Vec<BackupInfo>, bool), SyncError> {
    // Never list (and so never let retention delete in) a symlinked folder.
    if !package::check_dir(dir)? {
        return Ok((Vec::new(), false));
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), false)),
        Err(e) => return Err(SyncError::io(dir, e)),
    };
    let mut out = Vec::new();
    let mut truncated = false;
    for (i, entry) in entries.enumerate() {
        if i == MAX_DIR_ENTRIES {
            truncated = true;
            break;
        }
        let entry = entry.map_err(|e| SyncError::io(dir, e))?;
        let file = entry.file_name();
        let Some((taken_at, seq, kind)) = file.to_str().and_then(parse_backup_name) else {
            continue;
        };
        // `DirEntry::metadata` is an `lstat` on unix.
        let meta = match entry.metadata() {
            Ok(m) => m,
            // Raced with a deletion.
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(SyncError::io(entry.path(), e)),
        };
        if !meta.is_file() {
            continue;
        }
        out.push(BackupInfo {
            path: entry.path(),
            taken_at,
            size: meta.len(),
            seq,
            kind,
            validated: false,
        });
    }
    out.sort_by_key(BackupInfo::order_key);
    Ok((out, truncated))
}

/// Create this vault's backups folder `dir` (`<root>/<vault id>`) if needed: the root
/// recursively (missing components 0700; an existing root is the caller's and is left as it
/// is), then `dir` itself 0700, tightened to 0700 if it already exists with looser bits; a
/// symlink or non-directory at `dir` is [`SyncError::UnsafePackageDir`].
fn ensure_backups_dir(dir: &Path) -> Result<(), SyncError> {
    use rustix::fs::{Mode, OFlags, fchmod, fstat, open};
    use std::os::unix::fs::DirBuilderExt;
    if let Some(root) = dir.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)
            .map_err(|e| SyncError::io(root, e))?;
    }
    ensure_dir(dir)?;
    // Through a no-follow handle, so a link swapped in after the check is never chmodded.
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = open(dir, flags, Mode::empty()).map_err(|e| SyncError::io(dir, e.into()))?;
    let mode = fstat(&fd)
        .map_err(|e| SyncError::io(dir, e.into()))?
        .st_mode
        & 0o777;
    if u32::from(mode) & 0o077 != 0 {
        fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|e| SyncError::io(dir, e.into()))?;
    }
    Ok(())
}

/// Atomically write `bytes` as a new backup of the vault named `name`, taken at `now`, into
/// this vault's backups folder `dir` (created on demand); never overwrites an existing file
/// (same-second collisions get the next `-N`). Returns the path and the directory fsync
/// outcome: an inner `Err` means the file IS there but not confirmed durable.
pub(crate) fn write_snapshot(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    now: SystemTime,
    kind: BackupKind,
) -> Result<(PathBuf, Result<(), SyncError>), SyncError> {
    // A snapshot nothing could read back is not a backup (03 §2 read cap).
    crate::synced::check_vault_size(bytes)?;
    ensure_backups_dir(dir)?;
    let stamp = format_stamp(now);
    for seq in 1..=MAX_SEQ {
        let path = dir.join(snapshot_file_name(name, &stamp, kind, seq));
        match write_atomic_stat(&path, bytes, Mode::NoReplace) {
            Ok(written) => {
                tracing::info!(path = %path.display(), size = bytes.len(), "took backup");
                return Ok((path, written.dir_sync));
            }
            Err(SyncError::AlreadyExists(_)) => continue,
            Err(e) => return Err(e),
        }
    }
    Err(SyncError::AlreadyExists(
        dir.join(snapshot_file_name(name, &stamp, kind, 1)),
    ))
}

// ---------------------------------------------------------------------------------------------
// Kept copies of a damaged primary (code review of L-47, 2026-12-05)

/// Tag of a copy of a `vault.bin` that was classed as corrupt or tampered, kept right before
/// the in-memory vault rewrote it: `<name>-<stamp>-damaged[-N].vault.bin`. Same length as
/// [`UNSAVED_TAG`], so [`MAX_NAME_PART`] holds. The stamp check of [`parse_backup_name`]
/// rejects such names, so they are never listed, restored from, counted for the hourly rule
/// or touched by retention; only [`keep_damaged`] prunes them.
const DAMAGED_TAG: &str = "-damaged";

/// How many damaged copies a vault's backups folder keeps (the newest; anyone able to write
/// the synced file can make the app keep one per edit).
pub(crate) const MAX_DAMAGED_COPIES: usize = 5;

/// `(taken_at, seq)` of a damaged copy's file name, `None` for anything else.
fn parse_damaged_name(file: &str) -> Option<(SystemTime, u32)> {
    let file = package::nfc(file);
    let rest = file.strip_suffix(SNAPSHOT_EXT)?;
    let (rest, seq) = match rest.rsplit_once('-') {
        Some((head, n)) if !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()) => {
            (head, n.parse().ok()?)
        }
        _ => (rest, 1),
    };
    let rest = rest.strip_suffix(DAMAGED_TAG)?;
    let split = rest.len().checked_sub(STAMP_LEN)?;
    rest.get(..split)?.strip_suffix('-')?;
    Some((parse_stamp(rest.get(split..)?)?, seq))
}

/// The damaged copies in `dir` that count toward the cap (regular files only, not those
/// [`kept_for_its_label`]), newest first by `(taken_at, seq)`: `((taken_at, seq), path,
/// length)`.
type Damaged = ((SystemTime, u32), PathBuf, u64);

fn damaged_copies(dir: &Path) -> Result<Vec<Damaged>, SyncError> {
    if !package::check_dir(dir)? {
        return Ok(Vec::new());
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(SyncError::io(dir, e)),
    };
    let mut out = Vec::new();
    for entry in entries.take(MAX_DIR_ENTRIES) {
        let entry = entry.map_err(|e| SyncError::io(dir, e))?;
        let Some((at, seq)) = entry.file_name().to_str().and_then(parse_damaged_name) else {
            continue;
        };
        match entry.metadata() {
            Ok(m) if m.is_file() && !kept_for_its_label(&entry.path(), m.len()) => {
                out.push(((at, seq), entry.path(), m.len()))
            }
            _ => continue,
        }
    }
    out.sort_by_key(|(key, ..)| Reverse(*key));
    Ok(out)
}

/// Security review 2026-12-23 I-50: a damaged copy whose label names a format version other
/// than this build's is never pruned and does not count toward [`MAX_DAMAGED_COPIES`], as a
/// backup labelled 1 to 4 is never pruned (03 §4). Only a copy holding the whole prefix
/// (`len`, at least [`PREFIX_LEN`](vault_core::format::PREFIX_LEN) bytes) is exempt: a
/// primary with the full prefix and such a label is refused and never rewritten, so this build
/// never keeps a copy of it and only an earlier or a later build can have left one. A shorter
/// file is `Truncated` before its label is read (review of the 2026-12-23 fixes, A): such a
/// primary is damage and rewritten, so its copies count, are deduplicated and pruned like any
/// other. A label of 0 is damage, not a version (01 §1): such copies count too.
fn kept_for_its_label(path: &Path, len: u64) -> bool {
    if len < vault_core::format::PREFIX_LEN as u64 {
        return false;
    }
    match package::disk_format(path, &crate::NoopHooks) {
        package::DiskFormat::Version(v) => v != 0 && v != vault_core::FORMAT_VERSION,
        package::DiskFormat::NotAVault | package::DiskFormat::Unavailable => false,
    }
}

/// Keep `bytes` (a primary about to be rewritten because it was classed as corrupt or
/// tampered) as a damaged copy in `dir`, unless one of the newest [`MAX_DAMAGED_COPIES`]
/// already holds exactly these bytes (same size, same blake3): `Ok(None)` then. After a
/// write, only damaged copies past the newest [`MAX_DAMAGED_COPIES`] are deleted (failures
/// logged). Over the vault size cap: [`SyncError::VaultTooLarge`], nothing written.
///
/// `protect`: the first damaged copy this session kept (the first incident). It is never
/// pruned while it exists and counts towards the cap, so repeated flips can push out only
/// the copies after it.
pub(crate) fn keep_damaged(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    now: SystemTime,
    protect: Option<&Path>,
) -> Result<Option<PathBuf>, SyncError> {
    crate::synced::check_vault_size(bytes)?;
    let hash = blake3::hash(bytes);
    let kept = damaged_copies(dir)?;
    let duplicate = kept.iter().take(MAX_DAMAGED_COPIES).any(|(_, path, len)| {
        *len == bytes.len() as u64
            && crate::synced::read_package_entry_capped(path)
                .is_ok_and(|b| blake3::hash(&b) == hash)
    });
    if duplicate {
        return Ok(None);
    }
    ensure_backups_dir(dir)?;
    let stamp = format_stamp(now);
    // Past every copy of the same second, never into a number pruning freed: the newest
    // copy must sort newest, or the next prune deletes it.
    let first = parse_stamp(&stamp).map_or(1, |at| {
        kept.iter()
            .filter(|((t, _), ..)| *t == at)
            .map(|((_, seq), ..)| seq + 1)
            .max()
            .unwrap_or(1)
    });
    let mut written = None;
    for seq in first..=MAX_SEQ {
        let path = dir.join(tagged_file_name(name, &stamp, DAMAGED_TAG, seq));
        match write_atomic_stat(&path, bytes, Mode::NoReplace) {
            Ok(w) => {
                w.dir_sync?;
                written = Some(path);
                break;
            }
            Err(SyncError::AlreadyExists(_)) => continue,
            Err(e) => return Err(e),
        }
    }
    let path = written.ok_or_else(|| {
        SyncError::AlreadyExists(dir.join(tagged_file_name(name, &stamp, DAMAGED_TAG, 1)))
    })?;
    tracing::warn!(path = %path.display(), size = bytes.len(), "kept a copy of the damaged vault file before rewriting it");
    let all = damaged_copies(dir)?;
    let protected = protect.filter(|p| all.iter().any(|(_, q, _)| q == p));
    let room = MAX_DAMAGED_COPIES - usize::from(protected.is_some());
    let others = all
        .iter()
        .filter(|(_, q, _)| Some(q.as_path()) != protected);
    for (_, old, _) in others.skip(room) {
        if *old == path {
            continue;
        }
        if let Err(e) = fs::remove_file(old) {
            tracing::warn!(path = %old.display(), error = %e, "could not prune an old damaged copy");
        }
    }
    Ok(Some(path))
}

/// Run [`retain`] over this vault's backups folder `dir` and delete what it rejects, except `protect`
/// (the snapshot just written). Individual delete failures are logged and skipped.
///
/// Buckets are chosen on the header check ([`BackupInfo::validated`]), but a snapshot is
/// deleted only once every snapshot that displaces it (its bucket's holder, or for the monthly
/// cap every monthly keeper) is fully authenticated under the current vault key (L-04: a
/// header copied onto garbage passes the header check), and only if every such holder's
/// authenticated content is not older than the snapshot's own ([`not_older`] over their
/// [`Freshness`]; L-30: any authentic old copy of this vault, planted under a later name,
/// would otherwise evict the snapshots of every bucket it lands in), and only if every such
/// holder already holds everything the snapshot holds ([`holds_everything`]: merging the
/// snapshot, opened under the key, into the holder changes nothing; L-49, finding 79). Both
/// are opened from bytes read within the pass's budget; an opened holder is reused for the
/// next snapshot it displaces while no merge has changed it. The snapshot's freshness
/// comes from its plaintext; a forged value can only make it look newer, so kept. Otherwise it
/// is kept: when a holder fails (a forged body, or a snapshot sealed under a since-rotated
/// key), is older, or carries a stamp later than its own name plus [`NAME_SKEW`]
/// ([`within_name`]: a copy of the current file under past names), when the snapshot does not parse, when the pass has read
/// [`AUTH_BUDGET`] bytes (authentications and freshness reads together), or while locked.
/// Nothing about the listing changes.
pub(crate) fn apply_retention(
    dir: &Path,
    expect: &Expect,
    now: SystemTime,
    multiplier: f32,
    protect: &Path,
) -> Result<usize, SyncError> {
    // Locked: no key, nothing is deleted (cached verdicts from an earlier unlock included).
    if expect.authenticate.is_none() {
        return Ok(0);
    }
    let (infos, truncated) = list_checked(dir, expect, true)?;
    // A partial listing could hide the snapshot that should hold a bucket: delete nothing. The
    // caller reports the truncation once per session (L-32).
    if truncated {
        tracing::debug!(
            cap = MAX_DIR_ENTRIES,
            "backups listing truncated; retention skipped"
        );
        return Ok(0);
    }
    let mut budget = retention_budget();
    // L-50: only snapshots that authenticate under this session's key take part. A same-id
    // file under another key in the folder (the CLI shares one root for every package) holds
    // no bucket and is never deleted; one not checked within the budget is kept this pass.
    let mut snaps: Vec<&BackupInfo> = infos
        .iter()
        .filter(|i| i.kind == BackupKind::Snapshot && i.validated)
        .filter(|i| expect.authentic(i, &mut budget).is_some())
        .collect();
    snaps.sort_by_key(|a| a.order_key());
    // Holders opened this pass (finding 79), each paid once from the budget while a merge
    // into it changes nothing; an entry is dropped as soon as one does.
    let mut opened: HashMap<usize, Option<UnlockedVault>> = HashMap::new();
    let mut deleted = 0;
    for (i, fate) in decide(&snaps, now, multiplier).into_iter().enumerate() {
        let Fate::Delete(holders) = fate else {
            continue;
        };
        let path = &snaps[i].path;
        if path == protect {
            continue;
        }
        let Some(held) = holders
            .iter()
            .map(|&w| {
                expect
                    .authentic(snaps[w], &mut budget)
                    .map(|f| (f, snaps[w].taken_at))
            })
            .collect::<Option<Vec<(Freshness, SystemTime)>>>()
        else {
            continue;
        };
        // L-30: an authentic copy under a name that does not match its content (older content
        // under a later name, or newer content under an earlier one) protects nothing.
        if !held.iter().all(|(h, at)| within_name(h, *at)) {
            tracing::debug!(path = %path.display(), "kept a snapshot whose bucket holder is newer than its name");
            continue;
        }
        let Some(loser) = expect.plain_freshness(snaps[i], &mut budget) else {
            continue;
        };
        if !held.iter().all(|(h, _)| not_older(h, &loser)) {
            tracing::debug!(path = %path.display(), "kept a snapshot whose bucket holder is older");
            continue;
        }
        // L-49 / finding 79: three summary numbers, or per-item stamps, do not show a
        // rolled-back holder (an old file plus one edit, even to the same item) lacking the
        // loser's change: merging the loser into each holder must change nothing.
        let Some(lost) = expect.content(snaps[i], &mut budget) else {
            continue;
        };
        let mut covered = true;
        for &w in &holders {
            let held = opened
                .entry(w)
                .or_insert_with(|| expect.content(snaps[w], &mut budget));
            let (holds, altered) = match held.as_mut() {
                Some(h) => {
                    let holds = holds_everything(h, &lost);
                    (holds, !holds)
                }
                None => (false, false),
            };
            if altered {
                // The merge changed it: opened afresh if it is needed again.
                opened.remove(&w);
            }
            if !holds {
                covered = false;
                break;
            }
        }
        drop(lost);
        if !covered {
            tracing::debug!(path = %path.display(), "kept a snapshot holding content its bucket holder lacks");
            continue;
        }
        match fs::remove_file(path) {
            Ok(()) => deleted += 1,
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                tracing::warn!(path = %path.display(), error = %e, "could not delete old backup");
            }
        }
    }
    if deleted > 0 {
        tracing::debug!(deleted, "backup retention");
    }
    Ok(deleted)
}

/// 03 §4 snapshot policy (owner decision 2026-12-01): an automatic snapshot only when none
/// exists or the newest is at least [`SNAPSHOT_INTERVAL`] old. Nothing else triggers one.
pub(crate) fn should_snapshot(newest: Option<SystemTime>, now: SystemTime) -> bool {
    match newest {
        None => true,
        // `newest` is never after `now` (see `newest_snapshot`); a later one would not
        // suppress ours.
        Some(t) => now
            .duration_since(t)
            .map_or(true, |age| age >= SNAPSHOT_INTERVAL),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fr(max: Option<u64>, slots: Option<u64>, count: usize) -> Freshness {
        Freshness {
            max_item_modified_at: max,
            slots_modified_at: slots,
            item_count: count,
        }
    }

    /// L-30: "not older" is `>=` on every field, an absent stamp older than any present one.
    #[test]
    fn not_older_is_a_per_field_partial_order() {
        let s = fr(Some(100), Some(50), 3);
        assert!(not_older(&s, &s), "ties are not older");
        assert!(not_older(&fr(Some(101), Some(50), 3), &s));
        assert!(not_older(&fr(Some(100), Some(51), 4), &s));
        assert!(!not_older(&fr(Some(99), Some(50), 3), &s));
        assert!(!not_older(&fr(Some(100), Some(49), 3), &s));
        assert!(!not_older(&fr(Some(100), Some(50), 2), &s));
        // Newer on one field, older on another: older.
        assert!(!not_older(&fr(Some(200), Some(50), 2), &s));
        // Missing stamps.
        assert!(!not_older(&fr(None, Some(50), 3), &s));
        assert!(!not_older(&fr(Some(100), None, 3), &s));
        assert!(not_older(&s, &fr(None, None, 0)));
        assert!(not_older(&fr(None, None, 0), &fr(None, None, 0)));
    }

    /// L-30: a holder's stamps may be at most one day past the time in its own name.
    #[test]
    fn holder_stamps_may_not_pass_its_name() {
        let name = at(1_793_275_200);
        let ms = 1_793_275_200_000u64;
        let day = DAY * 1000;
        assert!(within_name(&fr(None, None, 0), name));
        assert!(within_name(&fr(Some(ms), Some(ms - 5), 1), name));
        assert!(within_name(&fr(Some(ms + day + 999), None, 1), name));
        assert!(!within_name(&fr(Some(ms + day + 1000), None, 1), name));
        assert!(!within_name(&fr(Some(ms), Some(ms + 2 * day), 1), name));
    }

    fn at(secs: i64) -> SystemTime {
        from_unix_secs(secs)
    }

    #[test]
    fn stamp_known_instants_round_trip() {
        for (secs, s) in [
            (0, "1970-01-01T00-00-00Z"),
            (951_868_799, "2000-02-29T23-59-59Z"),
            (1_793_196_191, "2026-10-28T14-03-11Z"),
            (1_793_275_200, "2026-10-29T12-00-00Z"),
            (-1, "1969-12-31T23-59-59Z"),
        ] {
            assert_eq!(format_stamp(at(secs)), s);
            assert_eq!(parse_stamp(s), Some(at(secs)), "{s}");
        }
        // Sub-seconds are dropped.
        assert_eq!(
            format_stamp(at(1_793_196_191) + Duration::from_millis(999)),
            "2026-10-28T14-03-11Z"
        );
    }

    #[test]
    fn stamp_rejects_malformed() {
        for s in [
            "",
            "2026-10-28T14-03-11",
            "2026-10-28T14:03:11Z",
            "2026-13-01T00-00-00Z",
            "2026-02-29T00-00-00Z",
            "2026-04-31T00-00-00Z",
            "2026-10-28T24-00-00Z",
            "2026-10-28T14-60-00Z",
            "2026-10-28t14-03-11Z",
            "+026-10-28T14-03-11Z",
        ] {
            assert_eq!(parse_stamp(s), None, "{s}");
        }
    }

    #[test]
    fn stamp_order_is_time_order() {
        let mut times: Vec<i64> = (0..500)
            .map(|i: i64| (i * 7_919_993 + i * i * 104_729) % 4_000_000_000)
            .collect();
        let mut stamps: Vec<String> = times.iter().map(|&s| format_stamp(at(s))).collect();
        times.sort_unstable();
        stamps.sort();
        let expected: Vec<String> = times.iter().map(|&s| format_stamp(at(s))).collect();
        assert_eq!(stamps, expected);
    }

    #[test]
    fn civil_days_round_trip() {
        for z in (-800_000..800_000).step_by(37) {
            let (y, m, d) = civil_from_days(z);
            assert_eq!(days_from_civil(y, m, d), z);
        }
    }

    #[test]
    fn file_names_parse_in_either_normalisation_form() {
        let t = at(1_793_196_191);
        for name in ["\u{c4}rzte", "A\u{308}rzte"] {
            let f = format!("{name}-2026-10-28T14-03-11Z-unsaved-2.vault.bin");
            assert_eq!(
                parse_backup_name(&f),
                Some((t, 2, BackupKind::Unsaved)),
                "{f}"
            );
        }
    }

    /// Names are read from the end: any vault name lists (the folder is keyed by vault id).
    #[test]
    fn file_names_parse() {
        let t = at(1_793_196_191);
        let stamp = "2026-10-28T14-03-11Z";
        for name in [
            "test",
            "my-vault",
            "conflict",
            "x-2026-01-01T00-00-00Z",
            "a-1",
        ] {
            for kind in [BackupKind::Snapshot, BackupKind::Unsaved] {
                for seq in [1, 2, 13] {
                    let f = snapshot_file_name(name, stamp, kind, seq);
                    assert_eq!(parse_backup_name(&f), Some((t, seq, kind)), "{f}");
                }
            }
        }
        assert_eq!(
            parse_backup_name("test-2026-10-28T14-03-11Z-unsaved-2.vault.bin"),
            Some((t, 2, BackupKind::Unsaved))
        );
        for bad in [
            "-2026-10-28T14-03-11Z.vault.bin",
            "2026-10-28T14-03-11Z.vault.bin",
            "test-2026-10-28T14-03-11Z.vault.bak",
            "test-2026-10-28T14-03-11Z.vault",
            "test-2026-10-28T14-03-11Z.vault.bin.bak",
            "test-2026-10-28T14-03-11Z-.vault.bin",
            "test-2026-10-28T14-03-11Z-x.vault.bin",
            "test-2026-10-28T14-03-11Z-unsaved-.vault.bin",
            "test-2026-10-28T14-03-11Z-unsavedx.vault.bin",
            "test-2026-10-28T14-03-11Z-2-unsaved.vault.bin",
            "test-2026-13-28T14-03-11Z.vault.bin",
            ".test-2026-10-28T14-03-11Z.vault.bin.tmp-0011aabb",
            "conflict-2026-10-28T14-03-11Z-vault 2.vault.bin",
            "conflict-2026-10-28T14-03-11Z-Test 2.vault",
            "notes.txt",
        ] {
            assert_eq!(parse_backup_name(bad), None, "{bad}");
        }
    }

    /// External scan 2026-12-04: the longest backup name (Unsaved, `-1000`) and its temp name
    /// fit in [`NAME_MAX`] bytes for any package name, and still parse.
    #[test]
    fn long_names_are_cut_to_fit() {
        assert_eq!(MAX_NAME_PART, 197);
        assert_eq!(format!("-{MAX_SEQ}").len(), MAX_SEQ_LEN);
        let t = at(1_793_196_191);
        let stamp = "2026-10-28T14-03-11Z";
        let combining = format!("{}e\u{301}\u{302}{}", "a".repeat(195), "b".repeat(60));
        let lone = format!("e{}", "\u{301}".repeat(200));
        for name in [
            "p".repeat(196),
            "p".repeat(197),
            "p".repeat(198),
            "p".repeat(249),
            "日".repeat(249),
            "\u{1F600}".repeat(124),
            combining.clone(),
            lone.clone(),
            ".".repeat(249),
            String::new(),
        ] {
            let part = name_part(&name);
            assert!(part.len() <= MAX_NAME_PART && !part.is_empty(), "{name}");
            for kind in [BackupKind::Snapshot, BackupKind::Unsaved] {
                for seq in [1, 2, MAX_SEQ] {
                    let f = snapshot_file_name(&name, stamp, kind, seq);
                    assert!(
                        f.len() + crate::atomic::TMP_NAME_OVERHEAD <= NAME_MAX,
                        "{f}"
                    );
                    assert_eq!(parse_backup_name(&f), Some((t, seq, kind)), "{f}");
                }
            }
        }
        let max = snapshot_file_name(&"p".repeat(300), stamp, BackupKind::Unsaved, MAX_SEQ);
        assert_eq!(max.len() + crate::atomic::TMP_NAME_OVERHEAD, NAME_MAX);
        // Short names are untouched; cuts land on character boundaries and keep a base
        // character with its marks.
        assert_eq!(name_part(&"p".repeat(197)), "p".repeat(197));
        assert_eq!(name_part(&"p".repeat(198)), "p".repeat(197));
        assert_eq!(name_part(&"日".repeat(249)), "日".repeat(65));
        assert_eq!(name_part(&"\u{1F600}".repeat(124)), "\u{1F600}".repeat(49));
        assert_eq!(name_part(&combining), "a".repeat(195));
        assert_eq!(name_part(&lone), FALLBACK_NAME);
        assert_eq!(name_part(""), FALLBACK_NAME);
        assert_eq!(name_part(&".".repeat(249)), ".".repeat(197));
        assert_eq!(name_part("."), ".");
    }

    /// Owner decision 2026-12-01: once an hour, nothing else.
    #[test]
    fn snapshot_policy() {
        let now = at(1_793_275_200);
        let hour = Duration::from_secs(HOUR);
        assert!(should_snapshot(None, now));
        assert!(!should_snapshot(Some(now), now));
        assert!(!should_snapshot(Some(now - hour / 2), now));
        assert!(!should_snapshot(
            Some(now - hour + Duration::from_secs(1)),
            now
        ));
        assert!(should_snapshot(Some(now - hour), now));
        assert!(should_snapshot(Some(now - 30 * hour), now));
    }

    // ---- retention ----

    /// 2026-10-29T12:00:00Z, a Thursday.
    const NOW: i64 = 1_793_275_200;
    const H: i64 = 3600;
    const D: i64 = 24 * H;

    fn info(age_secs: i64, kind: BackupKind) -> BackupInfo {
        let taken_at = at(NOW - age_secs);
        let stamp = format_stamp(taken_at);
        let (file, seq) = (snapshot_file_name("test", &stamp, kind, 1), 1);
        BackupInfo {
            path: PathBuf::from("/b").join(file),
            taken_at,
            size: 1,
            seq,
            kind,
            validated: true,
        }
    }

    /// 200 snapshots over a year:
    /// - 48 half-hourly in the last 24 h (ages 0:15 .. 23:45),
    /// - 2 a day (11:00 and 10:00 UTC) for days 1..=29 back (58),
    /// - 1 a day (11:00) for days 30..=83 back (54),
    /// - 1 a week (Thursdays 11:00) for days 84..=357 back (40).
    fn year_of_snapshots() -> Vec<BackupInfo> {
        let mut ages = Vec::new();
        ages.extend((0..48).map(|k| 15 * 60 + k * 30 * 60));
        for d in 1..=29 {
            ages.extend([d * D + H, d * D + 2 * H]);
        }
        ages.extend((30..=83).map(|d| d * D + H));
        ages.extend((0..40).map(|k| (84 + 7 * k) * D + H));
        assert_eq!(ages.len(), 200);
        ages.iter()
            .map(|&a| info(a, BackupKind::Snapshot))
            .collect()
    }

    fn age_of(i: &BackupInfo) -> i64 {
        NOW - unix_secs(i.taken_at)
    }

    /// Kept counts by age band `[< 24h, < 30d, < 12w, older]`, with the bands scaled by `m`.
    fn kept_by_band(keep: &[BackupInfo], m: i64) -> [usize; 4] {
        let mut out = [0; 4];
        for k in keep {
            let a = age_of(k);
            let band = if a < D * m {
                0
            } else if a < 30 * D * m {
                1
            } else if a < 84 * D * m {
                2
            } else {
                3
            };
            out[band] += 1;
        }
        out
    }

    #[test]
    fn retention_buckets_at_1x() {
        let infos = year_of_snapshots();
        let (keep, delete) = retain(&infos, at(NOW), 1.0);
        assert_eq!(keep.len() + delete.len(), 200);
        // 48 recent; 29 days; weeks Aug 3 .. Sep 28 = 9; months Nov 2025 .. Aug 2026 = 10.
        assert_eq!(kept_by_band(&keep, 1), [48, 29, 9, 10]);
        assert_eq!(keep.len(), 96);
        // In the daily band the kept one is the newer (11:00) of each pair.
        for k in keep.iter().filter(|k| (D..30 * D).contains(&age_of(k))) {
            assert_eq!(age_of(k) % D, H);
        }
        // Newest first, and the newest overall is kept.
        assert!(keep.windows(2).all(|w| w[0].taken_at >= w[1].taken_at));
        assert_eq!(keep[0], *infos.iter().max_by_key(|i| i.taken_at).unwrap());
    }

    #[test]
    fn unsaved_files_are_never_rotated() {
        let mut infos = year_of_snapshots();
        // Each shares a bucket with a newer snapshot, or lies beyond the monthly cap.
        let extras = [
            info(40 * D + 2 * H, BackupKind::Unsaved),
            info(40 * D + 3 * H, BackupKind::Unsaved),
            info(2_000 * D, BackupKind::Unsaved),
            info(2_000 * D + H, BackupKind::Unsaved),
            info(5 * D + 3 * H, BackupKind::Unsaved),
            info(5 * D + 4 * H, BackupKind::Unsaved),
        ];
        infos.extend(extras.iter().cloned());
        for m in [0.5, 1.0, 4.0] {
            let (keep, delete) = retain(&infos, at(NOW), m);
            for e in &extras {
                assert!(keep.contains(e), "{:?} dropped at {m}", e.path);
            }
            assert!(delete.iter().all(|d| d.kind == BackupKind::Snapshot));
            assert!(
                keep.windows(2)
                    .all(|w| w[0].order_key() <= w[1].order_key())
            );
        }
        // Snapshot rotation is unaffected by them.
        let (keep, _) = retain(&infos, at(NOW), 1.0);
        let snapshots: Vec<_> = keep
            .into_iter()
            .filter(|k| k.kind == BackupKind::Snapshot)
            .collect();
        assert_eq!(kept_by_band(&snapshots, 1), [48, 29, 9, 10]);
        // Alone, every unsaved file survives even when they share one day.
        let (keep, delete) = retain(&extras[4..], at(NOW), 1.0);
        assert_eq!(keep.len(), 2);
        assert!(delete.is_empty());
    }

    #[test]
    fn retention_buckets_at_2x_keep_more() {
        let infos = year_of_snapshots();
        let (keep, _) = retain(&infos, at(NOW), 2.0);
        // < 48 h: 48 + both of day 1 = 50.
        // < 60 d: days 2..=59, one each = 58.
        // < 24 w: weeks of Aug 3, 10, 17, 24 from the dailies + 11 earlier Thursdays = 15.
        // older: May 2026 back to Nov 2025 = 7 months (under the 72 cap).
        assert_eq!(kept_by_band(&keep, 2), [50, 58, 15, 7]);
        assert_eq!(keep.len(), 130);
        assert!(keep.len() > retain(&infos, at(NOW), 1.0).0.len());
    }

    #[test]
    fn monthly_cap_scales_and_newest_survives() {
        // 60 monthly snapshots, all beyond the weekly window.
        let infos: Vec<_> = (0..60)
            .map(|k| info((200 + 31 * k) * D, BackupKind::Snapshot))
            .collect();
        let (keep, _) = retain(&infos, at(NOW), 0.5);
        assert_eq!(keep.len(), 18);
        assert_eq!(keep[0].taken_at, at(NOW - 200 * D));
        assert_eq!(retain(&infos, at(NOW), 1.0).0.len(), 36);
        assert_eq!(retain(&infos, at(NOW), 4.0).0.len(), 60);
    }

    #[test]
    fn same_second_tie_breaks_on_suffix() {
        // Same-second pair: the `-2` one is newer and must win the day bucket.
        let mut a = info(40 * D, BackupKind::Snapshot);
        let mut b = a.clone();
        b.path = a
            .path
            .with_file_name(format!("test-{}-2.vault.bin", format_stamp(a.taken_at)));
        b.seq = 2;
        a.size = 2;
        let (keep, delete) = retain(&[a.clone(), b.clone()], at(NOW), 1.0);
        assert_eq!(keep, vec![b]);
        assert_eq!(delete, vec![a]);
        assert!(retain(&[], at(NOW), 1.0).0.is_empty());
    }

    #[test]
    fn unvalidated_files_take_no_slot_and_are_never_deleted() {
        // A genuine snapshot loses its month to a newer one only if that one is validated.
        let genuine = info(200 * D, BackupKind::Snapshot);
        let mut planted = info(195 * D, BackupKind::Snapshot);
        planted.validated = false;
        let mut planted_newest = info(0, BackupKind::Snapshot);
        planted_newest.validated = false;
        let recent = info(H, BackupKind::Snapshot);
        let all = [
            genuine.clone(),
            planted.clone(),
            planted_newest.clone(),
            recent.clone(),
        ];
        let (keep, delete) = retain(&all, at(NOW), 1.0);
        assert!(delete.is_empty());
        // Validated first, then unvalidated newest first.
        assert_eq!(keep, vec![recent, genuine.clone(), planted_newest, planted]);
        // Validated against validated, the newer still wins as before.
        let mut newer = info(195 * D, BackupKind::Snapshot);
        newer.path.set_file_name("test-newer.vault.bin");
        let (_, delete) = retain(&[genuine.clone(), newer], at(NOW), 1.0);
        assert_eq!(delete, vec![genuine]);
    }

    #[test]
    fn multiplier_is_clamped() {
        assert_eq!(clamp_multiplier(0.1), 0.5);
        assert_eq!(clamp_multiplier(9.0), 4.0);
        assert_eq!(clamp_multiplier(f32::NAN), 1.0);
        assert_eq!(clamp_multiplier(1.5), 1.5);
    }

    /// Review of the 2026-12-23 fixes, A: a primary shorter than the prefix (6 to 9 bytes)
    /// with the magic and a label other than 5 is `Truncated`, so it is damage and rewritten;
    /// its copies count, are deduplicated and pruned: at most five kept, identical bytes once.
    #[test]
    fn short_damaged_copies_count_whatever_their_label() {
        for label in [6u16, 1] {
            for len in [6usize, 9] {
                let dir = tempfile::tempdir().unwrap();
                let bytes = |i: u8| {
                    let mut b = vault_core::MAGIC.to_vec();
                    b.extend_from_slice(&label.to_be_bytes());
                    b.extend(std::iter::repeat_n(i, len - 6));
                    b
                };
                if len == 6 {
                    // Nothing trailing to vary: every save keeps the same bytes, kept once.
                    for i in 0..8 {
                        let now = at(1_800_000_000 + i);
                        keep_damaged(dir.path(), "t", &bytes(0), now, None).unwrap();
                    }
                    assert_eq!(
                        damaged_copies(dir.path()).unwrap().len(),
                        1,
                        "{label}/{len}"
                    );
                } else {
                    for i in 0..8u8 {
                        let now = at(1_800_000_000 + i64::from(i));
                        keep_damaged(dir.path(), "t", &bytes(i), now, None).unwrap();
                        // The same bytes again: not kept twice.
                        keep_damaged(dir.path(), "t", &bytes(i), now, None).unwrap();
                    }
                    assert_eq!(
                        damaged_copies(dir.path()).unwrap().len(),
                        MAX_DAMAGED_COPIES,
                        "{label}/{len}"
                    );
                }
                let on_disk = fs::read_dir(dir.path()).unwrap().count();
                assert!(
                    on_disk <= MAX_DAMAGED_COPIES,
                    "{label}/{len}: {on_disk} files"
                );
            }
        }
    }

    /// Bytes of a damaged primary as this build may keep it: the magic, `label`, then `fill`.
    fn labelled(label: u16, fill: u8) -> Vec<u8> {
        let mut b = vault_core::MAGIC.to_vec();
        b.extend_from_slice(&label.to_be_bytes());
        b.extend_from_slice(&[fill; 64]);
        b
    }

    /// Security review 2026-12-23 I-50: damaged copies labelled with a format version other
    /// than this build's (an earlier build's, 1 to 4, or a later one's) are never pruned and
    /// take none of the five places; copies this build keeps (label 0, no magic, the current
    /// label) are pruned to the newest five as before.
    #[test]
    fn damaged_copies_of_another_format_version_are_never_pruned() {
        let dir = tempfile::tempdir().unwrap();
        let name = "test";
        // Older than everything below, so pruning by time would take them first.
        let mut planted = Vec::new();
        for (i, label) in [1u16, 4, 6].into_iter().enumerate() {
            let stamp = format_stamp(at(1_700_000_000 + i as i64));
            let path = dir
                .path()
                .join(tagged_file_name(name, &stamp, DAMAGED_TAG, 1));
            fs::write(&path, labelled(label, i as u8)).unwrap();
            planted.push(path);
        }
        let mut kept = Vec::new();
        for i in 0..8u8 {
            let bytes = match i % 3 {
                0 => labelled(0, 100 + i),
                1 => labelled(vault_core::FORMAT_VERSION, 100 + i),
                _ => vec![100 + i; 3],
            };
            let now = at(1_800_000_000 + i64::from(i));
            let path = keep_damaged(dir.path(), name, &bytes, now, None)
                .unwrap()
                .unwrap();
            kept.push(path);
        }
        for p in &planted {
            assert!(p.exists(), "{} was pruned", p.display());
        }
        let counted = damaged_copies(dir.path()).unwrap();
        assert_eq!(counted.len(), MAX_DAMAGED_COPIES);
        let newest: Vec<&PathBuf> = kept.iter().rev().take(MAX_DAMAGED_COPIES).collect();
        for (_, path, _) in &counted {
            assert!(newest.contains(&path), "{} kept", path.display());
        }
        for old in &kept[..kept.len() - MAX_DAMAGED_COPIES] {
            assert!(!old.exists(), "{} not pruned", old.display());
        }
    }
}
