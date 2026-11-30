//! Snapshots and retention (03 §1, §4).
//!
//! Snapshots live in `<name>.vault/backups/` as `<name>-<YYYY-MM-DDTHH-MM-SSZ>.vault.bin`
//! (UTC), copies of the package's `vault.bin`. Two snapshots in the same second get `-2`,
//! `-3`, ... before `.vault.bin`. Conflict absorptions (03 §6) move the whole conflicted
//! package into the same directory as `conflict-<timestamp>-<original name>/`, or a per-file
//! copy as `conflict-<timestamp>-<original stem>.vault.bin`; they are listed but never rotated. Any other entry there is ignored and never deleted.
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
use vault_core::{LockedVault, Uuid};

use crate::atomic::{Mode, rename_no_replace, write_atomic_stat};
use crate::attachments::MAX_DIR_ENTRIES;
use crate::cloud::CloudHooks;
use crate::error::SyncError;
use crate::event::Freshness;
use crate::package::{self, backups_dir, ensure_dir, file_name, vault_name};

const HOUR: u64 = 3600;
const DAY: u64 = 24 * HOUR;
const WEEK: u64 = 7 * DAY;

/// A snapshot is taken on save when the newest existing one is older than this (03 §4).
pub(crate) const SNAPSHOT_INTERVAL: Duration = Duration::from_secs(HOUR);

/// Retention multiplier bounds and default (03 §4 "Settings").
pub const RETENTION_MULTIPLIER_MIN: f32 = 0.5;
pub const RETENTION_MULTIPLIER_MAX: f32 = 4.0;
pub const RETENTION_MULTIPLIER_DEFAULT: f32 = 1.0;

/// Length of `YYYY-MM-DDTHH-MM-SSZ`.
const STAMP_LEN: usize = 20;
const CONFLICT_PREFIX: &str = "conflict-";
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
/// Most Unsaved copies per location the covering check finds authentic and compares before it
/// writes a new copy (L-34). Copies that do not authenticate are skipped without counting,
/// bounded by [`NEWEST_PROBES`] reads and the [`AUTH_BUDGET`] bytes of the pass.
pub(crate) const COVER_PROBES: usize = 8;

/// One entry in the backups directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupInfo {
    /// A `.vault.bin` snapshot file, or the directory of an absorbed conflict package (pass
    /// either to `restore_from`).
    pub path: PathBuf,
    /// Parsed from the file name (second precision), not from filesystem metadata.
    pub taken_at: SystemTime,
    /// File size; for a conflict package, the size of its `vault.bin` (0 if absent).
    pub size: u64,
    /// Orders files that share a `taken_at` second: the `-N` file-name suffix for snapshots
    /// (1 when absent), 0 for conflict copies (03 §6).
    pub seq: u32,
    /// Parsed from the file name, like `taken_at`.
    pub kind: BackupKind,
    /// The file (a conflict package's `vault.bin`) starts with a vault header of a supported
    /// version carrying this vault's id (L-04). `false` for anything else, and for an evicted
    /// (cloud-only) file, which is not downloaded to be checked. Such an
    /// entry is shown as unknown, never deleted by retention, never counted as a snapshot.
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
    /// `conflict-<timestamp>-<original name>/`: an absorbed conflicted package, or
    /// `conflict-<timestamp>-<original stem>.vault.bin`: an absorbed per-file copy (03 §6).
    Conflict,
}

/// How a listed backup stands (security review 2026-11-28 I-19), from
/// `SyncedVault::backup_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupState {
    /// [`BackupInfo::validated`]: a local file whose header names this vault.
    Validated,
    /// Named like one of ours but evicted by the cloud provider (a cloud-only placeholder):
    /// not downloaded to be checked. Never pruned, never a retention holder, not counted by
    /// the hourly rule; restoring it downloads it first.
    NotDownloaded,
    /// A local file that did not pass the header check.
    Unknown,
}

impl BackupInfo {
    /// An absorbed conflicted copy (`conflict-<timestamp>-<orig>`: a package directory, or a
    /// per-file copy's `.vault.bin` file) rather than one of our own snapshots.
    pub fn is_conflict(&self) -> bool {
        self.kind == BackupKind::Conflict
    }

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

fn snapshot_file_name(name: &str, stamp: &str, kind: BackupKind, seq: u32) -> String {
    let tag = if kind == BackupKind::Unsaved {
        UNSAVED_TAG
    } else {
        ""
    };
    if seq <= 1 {
        format!("{name}-{stamp}{tag}{SNAPSHOT_EXT}")
    } else {
        format!("{name}-{stamp}{tag}-{seq}{SNAPSHOT_EXT}")
    }
}

/// `(taken_at, same-second sequence, kind)` for a file we manage, `None` for anything else.
/// `file` and `name` are compared in NFC: a provider may deliver either in NFD.
///
/// A name that reads both as one of our snapshots and as a conflict copy (possible only for a
/// vault named `conflict`, or `conflict-<stamp>`) is the snapshot: that reading is the more
/// specific match, and a vault whose snapshots read as conflicts would never see a snapshot
/// (one per save) nor prune one.
fn parse_file_name(file: &str, name: &str) -> Option<(SystemTime, u32, BackupKind)> {
    let (file, name) = (package::nfc(file), package::nfc(name));
    let (file, name) = (file.as_ref(), name.as_ref());
    parse_snapshot_name(file, name).or_else(|| parse_conflict_name(file))
}

/// `<name>-<stamp>[-unsaved][-N].vault.bin`.
fn parse_snapshot_name(file: &str, name: &str) -> Option<(SystemTime, u32, BackupKind)> {
    let rest = file
        .strip_prefix(name)?
        .strip_prefix('-')?
        .strip_suffix(SNAPSHOT_EXT)?;
    let t = parse_stamp(rest.get(..STAMP_LEN)?)?;
    let tail = rest.get(STAMP_LEN..)?;
    let (kind, tail) = match tail.strip_prefix(UNSAVED_TAG) {
        Some(t) => (BackupKind::Unsaved, t),
        None => (BackupKind::Snapshot, tail),
    };
    let (t, seq) = parse_seq(t, tail)?;
    Some((t, seq, kind))
}

/// `conflict-<stamp>-<original name>` (03 §6), with a non-empty original name.
fn parse_conflict_name(file: &str) -> Option<(SystemTime, u32, BackupKind)> {
    let rest = file.strip_prefix(CONFLICT_PREFIX)?;
    let t = parse_stamp(rest.get(..STAMP_LEN)?)?;
    let orig = rest.get(STAMP_LEN..)?.strip_prefix('-')?;
    (!orig.is_empty()).then_some((t, 0, BackupKind::Conflict))
}

/// `""` is sequence 1; `-N` is N.
fn parse_seq(t: SystemTime, tail: &str) -> Option<(SystemTime, u32)> {
    match tail {
        "" => Some((t, 1)),
        tail => {
            let digits = tail.strip_prefix('-')?;
            if digits.is_empty() || !digits.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            Some((t, digits.parse().ok()?))
        }
    }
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
/// (possibly the only copy of edits that could not be saved) and [`BackupKind::Conflict`]
/// copies (03 §6: never delete a conflict copy) are always kept; they are user-managed, with
/// no automatic pruning or cap. Unvalidated files are kept too and take no slot, so a planted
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
}

impl Checks {
    /// Record a backup file this session has just written (L-27): it counts as validated
    /// (header check passed) for as long as it keeps its current stamp, even if its header is
    /// longer than [`MAX_HEADER_LEN`]; a [`BackupKind::Snapshot`] also becomes the newest own
    /// snapshot for the hourly rule. A file that cannot be stat'ed is not recorded.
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
    pub hooks: &'a dyn CloudHooks,
    pub checks: &'a Mutex<Checks>,
    /// Full authentication of a file's bytes under the unlocked vault key; `None` while
    /// locked, when retention deletes nothing.
    pub authenticate: Option<Authenticate<'a>>,
}

/// The file a check reads: a conflict package's `vault.bin`, else the entry itself. A
/// conflict entry is either shape on disk (03 §6 step 4): a whole package moved in as a
/// directory, or a per-file copy moved in as `conflict-<stamp>-<stem>.vault.bin`; decided by
/// an `lstat` (a symlinked entry is the entry itself, which no check follows).
pub(crate) fn checked_path(info: &BackupInfo) -> PathBuf {
    let is_dir = || fs::symlink_metadata(&info.path).is_ok_and(|m| m.is_dir());
    if info.kind == BackupKind::Conflict && is_dir() {
        package::vault_file(&info.path)
    } else {
        info.path.clone()
    }
}

impl Expect<'_> {
    fn checks(&self) -> std::sync::MutexGuard<'_, Checks> {
        self.checks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The cached verdict for `path` if its stamp is unchanged, and the current stamp.
    /// `None` stamp: not a local regular file.
    fn cached(&self, path: &Path) -> (Option<FileStamp>, Option<Seen>) {
        if self.hooks.is_evicted(path) {
            return (None, None);
        }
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
        let path = checked_path(info);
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
        let path = checked_path(info);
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
        let path = checked_path(info);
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

/// Every snapshot and conflict package of the vault package at `package`: validated entries
/// newest first, then the unvalidated ones newest first. Checks every listed entry, or with
/// `snapshots_only` only `Snapshot` names (the rest stay unvalidated; retention never deletes
/// them anyway). A missing backups directory is an empty list; a symlinked one is
/// [`SyncError::UnsafePackageDir`].
pub(crate) fn list_backups(
    package: &Path,
    expect: &Expect,
    snapshots_only: bool,
) -> Result<Vec<BackupInfo>, SyncError> {
    list_checked(package, expect, snapshots_only).map(|(list, _)| list)
}

/// [`list_backups`], and whether the directory listing was truncated at the cap.
fn list_checked(
    package: &Path,
    expect: &Expect,
    snapshots_only: bool,
) -> Result<(Vec<BackupInfo>, bool), SyncError> {
    let (mut out, truncated) = scan(package)?;
    expect.checks().truncated = truncated;
    if truncated && snapshots_only {
        // Retention skips a truncated listing; reading headers for it would be wasted.
        return Ok((out, true));
    }
    let listed: HashSet<PathBuf> = out.iter().map(checked_path).collect();
    // Entries outside `backups/` (local fallback copies, L-34) keep their memo; that folder
    // is capped too.
    let home = backups_dir(package);
    expect
        .checks()
        .seen
        .retain(|p, _| listed.contains(p) || !p.starts_with(&home));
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
/// it was written with, whatever its header and wherever it falls in the listing).
pub(crate) fn newest_snapshot(
    package: &Path,
    expect: &Expect,
    now: SystemTime,
) -> Result<Option<SystemTime>, SyncError> {
    let listed = scan(package)?
        .0
        .iter()
        // Only past snapshots: a future-dated name from a skewed clock must not shadow the real
        // newest. Conflict and unsaved copies are not backups of the disk.
        .filter(|b| b.kind == BackupKind::Snapshot && b.taken_at <= now)
        .take(NEWEST_PROBES)
        .find(|b| expect.admits(b))
        .map(|b| b.taken_at);
    Ok(listed.max(expect.own_newest(now)))
}

/// The managed names in `backups/`, all unvalidated, newest first, and whether the directory
/// held more than the [`MAX_DIR_ENTRIES`] entries read (L-06).
fn scan(package: &Path) -> Result<(Vec<BackupInfo>, bool), SyncError> {
    let dir = backups_dir(package);
    let name = vault_name(package);
    // Never list (and so never let retention delete in) a symlinked `backups/`.
    if !package::check_dir(&dir)? {
        return Ok((Vec::new(), false));
    }
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((Vec::new(), false)),
        Err(e) => return Err(SyncError::io(&dir, e)),
    };
    let mut out = Vec::new();
    let mut truncated = false;
    for (i, entry) in entries.enumerate() {
        if i == MAX_DIR_ENTRIES {
            truncated = true;
            break;
        }
        let entry = entry.map_err(|e| SyncError::io(&dir, e))?;
        let file = entry.file_name();
        let Some(file) = file.to_str() else { continue };
        let Some((taken_at, seq, kind)) = parse_file_name(file, &name) else {
            continue;
        };
        // `DirEntry::metadata` is an `lstat` on unix: a symlinked entry is neither a file
        // nor a directory here and is skipped, never followed.
        let meta = match entry.metadata() {
            Ok(m) => m,
            // Raced with a deletion (another device's retention, say).
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(SyncError::io(entry.path(), e)),
        };
        let size = if meta.is_file() {
            meta.len()
        } else if meta.is_dir() && kind == BackupKind::Conflict {
            match fs::symlink_metadata(package::vault_file(&entry.path())) {
                // A conflict package whose vault.bin is a link (D-1): never listed, so never
                // opened, restored or deleted through it. Move it away to recover.
                Ok(m) if m.file_type().is_symlink() => continue,
                Ok(m) if m.is_file() => m.len(),
                _ => 0,
            }
        } else {
            continue;
        };
        out.push(BackupInfo {
            path: entry.path(),
            taken_at,
            size,
            seq,
            kind,
            validated: false,
        });
    }
    out.sort_by_key(BackupInfo::order_key);
    Ok((out, truncated))
}

/// Atomically write `bytes` as a new snapshot taken at `now`; never overwrites an existing
/// file (same-second collisions get the next `-N`). Returns the path and the directory fsync
/// outcome: an inner `Err` means the file IS there but not confirmed durable.
pub(crate) fn write_snapshot(
    package: &Path,
    bytes: &[u8],
    now: SystemTime,
    kind: BackupKind,
) -> Result<(PathBuf, Result<(), SyncError>), SyncError> {
    // A snapshot nothing could read back is not a backup (03 §2 read cap).
    crate::synced::check_vault_size(bytes)?;
    let dir = backups_dir(package);
    ensure_dir(&dir)?;
    write_snapshot_in(&dir, &vault_name(package), bytes, now, kind)
}

/// [`write_snapshot`] into the existing directory `dir`, for the vault named `name`. Also
/// writes the local fallback copies (L-05), which follow the same naming.
pub(crate) fn write_snapshot_in(
    dir: &Path,
    name: &str,
    bytes: &[u8],
    now: SystemTime,
    kind: BackupKind,
) -> Result<(PathBuf, Result<(), SyncError>), SyncError> {
    crate::synced::check_vault_size(bytes)?;
    let stamp = format_stamp(now);
    for seq in 1..=1000 {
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

/// `(taken_at, seq)` of an Unsaved copy named `<any name>-<stamp>-unsaved[-N].vault.bin`. The
/// local fallback directory is keyed by vault id, so a copy written before the package was
/// renamed still lists.
fn parse_fallback_name(file: &str) -> Option<(SystemTime, u32)> {
    let file = package::nfc(file);
    let rest = file.strip_suffix(SNAPSHOT_EXT)?;
    let before = rest.get(..rest.rfind(UNSAVED_TAG)?)?;
    let name = before.get(..before.len().checked_sub(STAMP_LEN + 1)?)?;
    if name.is_empty() {
        return None;
    }
    match parse_snapshot_name(&file, name)? {
        (t, seq, BackupKind::Unsaved) => Some((t, seq)),
        _ => None,
    }
}

/// The Unsaved copies in the local fallback directory `dir` (L-05), unvalidated. Only regular
/// files with a matching name; a missing directory is an empty list, a symlinked one is
/// [`SyncError::UnsafePackageDir`]. Capped at [`MAX_DIR_ENTRIES`] like `backups/`.
fn scan_fallback(dir: &Path) -> Result<Vec<BackupInfo>, SyncError> {
    if !package::check_dir(dir)? {
        return Ok(Vec::new());
    }
    let entries = fs::read_dir(dir).map_err(|e| SyncError::io(dir, e))?;
    let mut out = Vec::new();
    for entry in entries.take(MAX_DIR_ENTRIES) {
        let entry = entry.map_err(|e| SyncError::io(dir, e))?;
        let file = entry.file_name();
        let Some((taken_at, seq)) = file.to_str().and_then(parse_fallback_name) else {
            continue;
        };
        // An lstat: symlinks are skipped, never followed.
        match entry.metadata() {
            Ok(m) if m.is_file() => out.push(BackupInfo {
                path: entry.path(),
                taken_at,
                size: m.len(),
                seq,
                kind: BackupKind::Unsaved,
                validated: false,
            }),
            _ => continue,
        }
    }
    Ok(out)
}

/// The Unsaved copies in the local fallback directory `dir`, validated like the package's
/// backups, in listing order.
pub(crate) fn list_fallback(dir: &Path, expect: &Expect) -> Result<Vec<BackupInfo>, SyncError> {
    let mut out = scan_fallback(dir)?;
    for info in &mut out {
        info.validated = expect.admits(info);
    }
    out.sort_by_key(BackupInfo::order_key);
    Ok(out)
}

/// Run [`retain`] over the backups directory and delete what it rejects, except `protect`
/// (the snapshot just written). Individual delete failures are logged and skipped.
///
/// Buckets are chosen on the header check ([`BackupInfo::validated`]), but a snapshot is
/// deleted only once every snapshot that displaces it (its bucket's holder, or for the monthly
/// cap every monthly keeper) is fully authenticated under the current vault key (L-04: a
/// header copied onto garbage passes the header check), and only if every such holder's
/// authenticated content is not older than the snapshot's own ([`not_older`] over their
/// [`Freshness`]; L-30: any authentic old copy of this vault, planted under a later name,
/// would otherwise evict the snapshots of every bucket it lands in). The snapshot's freshness
/// comes from its plaintext; a forged value can only make it look newer, so kept. Otherwise it
/// is kept: when a holder fails (a forged body, or a snapshot sealed under a since-rotated
/// key), is older, or carries a stamp later than its own name plus [`NAME_SKEW`]
/// ([`within_name`]: a copy of the current file under past names), when the snapshot does not parse, when the pass has read
/// [`AUTH_BUDGET`] bytes (authentications and freshness reads together), or while locked.
/// Nothing about the listing changes.
pub(crate) fn apply_retention(
    package: &Path,
    expect: &Expect,
    now: SystemTime,
    multiplier: f32,
    protect: &Path,
) -> Result<usize, SyncError> {
    let (infos, truncated) = list_checked(package, expect, true)?;
    // A partial listing could hide the snapshot that should hold a bucket: delete nothing. The
    // caller reports the truncation once per session (L-32).
    if truncated {
        tracing::debug!(
            cap = MAX_DIR_ENTRIES,
            "backups listing truncated; retention skipped"
        );
        return Ok(0);
    }
    let mut snaps: Vec<&BackupInfo> = infos
        .iter()
        .filter(|i| i.kind == BackupKind::Snapshot && i.validated)
        .collect();
    snaps.sort_by_key(|a| a.order_key());
    let mut budget = AUTH_BUDGET;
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

/// Move a whole conflicted package into the backups directory as `conflict-<timestamp>-<original
/// name>/` (03 §6 step 4); never deletes it. Returns the new path.
pub(crate) fn absorb_conflict_package(
    package: &Path,
    src: &Path,
    now: SystemTime,
) -> Result<PathBuf, SyncError> {
    move_conflict(package, src, &file_name(src), now)
}

/// Move a per-file conflicted copy of `vault.bin` (`<pkg>/vault 2.bin`, ...) into the backups
/// directory as `conflict-<timestamp>-<original stem>.vault.bin` (03 §6 step 4), so it lists
/// and restores like a snapshot file. Returns the new path.
pub(crate) fn absorb_conflict_file(
    package: &Path,
    src: &Path,
    now: SystemTime,
) -> Result<PathBuf, SyncError> {
    let orig = file_name(src);
    let stem = match orig.len().checked_sub(".bin".len()) {
        Some(i) if i > 0 && orig.is_char_boundary(i) && orig[i..].eq_ignore_ascii_case(".bin") => {
            &orig[..i]
        }
        _ => orig.as_str(),
    };
    move_conflict(package, src, &format!("{stem}{SNAPSHOT_EXT}"), now)
}

/// Rename `src` to `backups/conflict-<stamp>-<target>`; never deletes it. A name clash in the
/// same second inserts `-N-` after the timestamp.
fn move_conflict(
    package: &Path,
    src: &Path,
    target: &str,
    now: SystemTime,
) -> Result<PathBuf, SyncError> {
    let dir = backups_dir(package);
    ensure_dir(&dir)?;
    let stamp = format_stamp(now);
    for n in 1..=1000 {
        let dst = if n == 1 {
            dir.join(format!("{CONFLICT_PREFIX}{stamp}-{target}"))
        } else {
            dir.join(format!("{CONFLICT_PREFIX}{stamp}-{n}-{target}"))
        };
        // Same filesystem (a sibling of our package, or a file inside it). Atomic and never
        // replacing: a name taken meanwhile (another device absorbing too) moves on to `-N-`.
        match rename_no_replace(src, &dst) {
            Ok(()) => {}
            Err(SyncError::AlreadyExists(_)) => continue,
            Err(e) => return Err(e),
        }
        tracing::info!(from = %src.display(), to = %dst.display(), "absorbed conflicted copy");
        return Ok(dst);
    }
    Err(SyncError::AlreadyExists(
        dir.join(format!("{CONFLICT_PREFIX}{stamp}-{target}")),
    ))
}

/// 03 §4 snapshot policy.
pub(crate) fn should_snapshot(
    newest: Option<SystemTime>,
    now: SystemTime,
    item_count_decreased: bool,
    first_save_after_unlock: bool,
) -> bool {
    let stale = match newest {
        None => true,
        // A future-dated newest snapshot (clock skew across devices) does not suppress ours.
        Some(t) => now
            .duration_since(t)
            .map_or(true, |age| age >= SNAPSHOT_INTERVAL),
    };
    stale || item_count_decreased || first_save_after_unlock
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
        let (nfc, nfd) = ("\u{c4}rzte", "A\u{308}rzte");
        for (file_name, vault) in [(nfc, nfd), (nfd, nfc), (nfd, nfd)] {
            let f = format!("{file_name}-2026-10-28T14-03-11Z-unsaved-2.vault.bin");
            assert_eq!(
                parse_file_name(&f, vault),
                Some((t, 2, BackupKind::Unsaved)),
                "{f}"
            );
        }
        let conflict = format!("conflict-2026-10-28T14-03-11Z-{nfd} 2.vault");
        assert_eq!(
            parse_file_name(&conflict, nfc),
            Some((t, 0, BackupKind::Conflict))
        );
        // More than a normalisation difference: not ours.
        assert_eq!(
            parse_file_name("Arzte-2026-10-28T14-03-11Z.vault.bin", nfc),
            None
        );
    }

    #[test]
    fn file_names_parse() {
        let t = at(1_793_196_191);
        assert_eq!(
            parse_file_name("test-2026-10-28T14-03-11Z.vault.bin", "test"),
            Some((t, 1, BackupKind::Snapshot))
        );
        assert_eq!(
            parse_file_name("test-2026-10-28T14-03-11Z-3.vault.bin", "test"),
            Some((t, 3, BackupKind::Snapshot))
        );
        assert_eq!(
            parse_file_name("test-2026-10-28T14-03-11Z-unsaved.vault.bin", "test"),
            Some((t, 1, BackupKind::Unsaved))
        );
        assert_eq!(
            parse_file_name("test-2026-10-28T14-03-11Z-unsaved-2.vault.bin", "test"),
            Some((t, 2, BackupKind::Unsaved))
        );
        for kind in [BackupKind::Snapshot, BackupKind::Unsaved] {
            for seq in [1, 2, 13] {
                let f = snapshot_file_name("test", "2026-10-28T14-03-11Z", kind, seq);
                assert_eq!(parse_file_name(&f, "test"), Some((t, seq, kind)), "{f}");
            }
        }
        assert_eq!(
            parse_file_name(
                "conflict-2026-10-28T14-03-11Z-test (Mac's conflicted copy).vault",
                "test"
            ),
            Some((t, 0, BackupKind::Conflict))
        );
        assert_eq!(
            parse_file_name("my-vault-2026-10-28T14-03-11Z.vault.bin", "my-vault"),
            Some((t, 1, BackupKind::Snapshot))
        );
        for bad in [
            "other-2026-10-28T14-03-11Z.vault.bin",
            "test-2026-10-28T14-03-11Z.vault.bak",
            "test-2026-10-28T14-03-11Z.vault",
            "test-2026-10-28T14-03-11Z.vault.bin.bak",
            "test-2026-10-28T14-03-11Z-.vault.bin",
            "test-2026-10-28T14-03-11Z-x.vault.bin",
            "test-2026-10-28T14-03-11Z-unsaved-.vault.bin",
            "test-2026-10-28T14-03-11Z-unsavedx.vault.bin",
            ".test-2026-10-28T14-03-11Z.vault.bin.tmp-0011aabb",
            "conflict-2026-10-28T14-03-11Z-",
            "conflict-garbage-test.vault",
            "notes.txt",
        ] {
            assert_eq!(parse_file_name(bad, "test"), None, "{bad}");
        }
    }

    /// Bug hunt 2026-11-22 L1: for a vault named `conflict` (or `conflict-<stamp>`) every
    /// snapshot name also starts with `conflict-<stamp>-`; it must still read as ours.
    #[test]
    fn a_vault_named_conflict_reads_its_own_snapshots() {
        let t = at(1_793_196_191);
        let stamp = "2026-10-28T14-03-11Z";
        for kind in [BackupKind::Snapshot, BackupKind::Unsaved] {
            for seq in [1, 2, 13] {
                let f = snapshot_file_name("conflict", stamp, kind, seq);
                assert_eq!(parse_file_name(&f, "conflict"), Some((t, seq, kind)), "{f}");
            }
        }
        // Real conflict copies of the `conflict.vault` package still read as conflicts: a
        // whole package, its `-N-` same-second form, and an absorbed per-file copy.
        for f in [
            format!("conflict-{stamp}-conflict.vault"),
            format!("conflict-{stamp}-conflict 2.vault"),
            format!("conflict-{stamp}-2-conflict.vault"),
            format!("conflict-{stamp}-vault 2.vault.bin"),
            format!("conflict-{stamp}-2-vault 2.vault.bin"),
        ] {
            assert_eq!(
                parse_file_name(&f, "conflict"),
                Some((t, 0, BackupKind::Conflict)),
                "{f}"
            );
        }
        // A vault named like a conflict prefix plus a stamp.
        let name = format!("conflict-{stamp}");
        let f = snapshot_file_name(&name, stamp, BackupKind::Snapshot, 1);
        assert_eq!(
            parse_file_name(&f, &name),
            Some((t, 1, BackupKind::Snapshot))
        );
        // For any other vault those names are conflicts (never snapshots of `test`).
        assert_eq!(
            parse_file_name(&format!("conflict-{stamp}.vault.bin"), "test"),
            None
        );
        assert_eq!(
            parse_file_name(&format!("conflict-{stamp}-2.vault.bin"), "test"),
            Some((t, 0, BackupKind::Conflict))
        );
    }

    #[test]
    fn snapshot_policy() {
        let now = at(1_793_275_200);
        let hour = Duration::from_secs(HOUR);
        assert!(should_snapshot(None, now, false, false));
        assert!(!should_snapshot(Some(now - hour / 2), now, false, false));
        assert!(should_snapshot(Some(now - hour), now, false, false));
        assert!(should_snapshot(Some(now - hour / 2), now, true, false));
        assert!(should_snapshot(Some(now - hour / 2), now, false, true));
        assert!(should_snapshot(Some(now + hour), now, false, false));
    }

    // ---- retention ----

    /// 2026-10-29T12:00:00Z, a Thursday.
    const NOW: i64 = 1_793_275_200;
    const H: i64 = 3600;
    const D: i64 = 24 * H;

    fn info(age_secs: i64, kind: BackupKind) -> BackupInfo {
        let taken_at = at(NOW - age_secs);
        let stamp = format_stamp(taken_at);
        let (file, seq) = match kind {
            BackupKind::Conflict => (format!("conflict-{stamp}-test (conflicted copy).vault"), 0),
            _ => (snapshot_file_name("test", &stamp, kind, 1), 1),
        };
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
    fn unsaved_and_conflict_files_are_never_rotated() {
        let mut infos = year_of_snapshots();
        // Each shares a bucket with a newer snapshot, or lies beyond the monthly cap.
        let extras = [
            info(40 * D + 2 * H, BackupKind::Unsaved),
            info(40 * D + 3 * H, BackupKind::Conflict),
            info(2_000 * D, BackupKind::Unsaved),
            info(2_000 * D + H, BackupKind::Conflict),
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
}
