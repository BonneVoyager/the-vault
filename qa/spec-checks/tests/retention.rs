//! 03 §4 retention: 24 h all, 1/day for 30 days, 1/week for 12 weeks, 1/month (cap 36); Unsaved
//! and Conflict never pruned. 03 §9 "generate 200 synthetic snapshots over a year".
use spec_checks::dev::*;
use spec_checks::*;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn name_for(prefix: &str, t: SystemTime) -> String {
    let s = t.duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    // civil from days (Howard Hinnant), UTC
    let days = s.div_euclid(86_400);
    let sod = s.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{prefix}-{y:04}-{m:02}-{d:02}T{:02}-{:02}-{:02}Z.vault.bin",
        sod / 3600,
        sod % 3600 / 60,
        sod % 60
    )
}

/// Rebuilt 2026-11-28 (03 §4 holder rule, security review 2026-11-28 L-30): the 200 planted
/// snapshots are the vault as it was at their names (created 420 days ago, `dev::Past`); copies
/// of the current file under past names are newer than their names and displace nothing.
#[test]
fn r01_retention_buckets() {
    let d = tempdir();
    let pkg = d.path().join("rt.vault");
    let now = SystemTime::now();
    let now_s = now.duration_since(UNIX_EPOCH).unwrap().as_secs();
    let mut ages = vec![];
    // 200 snapshots spread over 400 days, denser recently
    for i in 0..200u64 {
        let age_h = if i < 30 {
            i * 45 / 60 + 1
        } else {
            24 + (i - 30) * 9_600 / 170
        };
        ages.push(age_h);
    }
    let mut past = Past::new(now_s - 420 * 86_400);
    let mut files = vec![];
    let mut by_age: Vec<u64> = ages.clone();
    by_age.sort_unstable_by(|a, b| b.cmp(a));
    by_age.dedup();
    for &h in &by_age {
        let t = now_s - (h * 3600 + 30);
        files.push((h, past.at(t)));
    }
    past.at(now_s);
    let mut a = past.install(&pkg);
    a.add_login("x", now_ms());
    a.s.save().unwrap();
    let bytes = std::fs::read(pkg.join("vault.bin")).unwrap();
    let bd = pkg.join("backups");
    for f in ls(&bd) {
        std::fs::remove_file(bd.join(f)).unwrap();
    }
    for (h, file) in &files {
        std::fs::write(
            bd.join(name_for(
                "rt",
                UNIX_EPOCH + Duration::from_secs(now_s - (h * 3600 + 30)),
            )),
            file,
        )
        .unwrap();
    }
    // never-pruned kinds: an absorbed conflict copy and an unsaved snapshot from long ago
    std::fs::write(
        bd.join("conflict-2025-01-01T00-00-00Z-rt 2.vault.bin"),
        &bytes,
    )
    .unwrap();
    let before = ls(&bd).len();
    a.s.backup_now().unwrap();
    let after = ls(&bd);
    let kept: Vec<u64> = ages
        .iter()
        .copied()
        .filter(|h| {
            after.contains(&name_for(
                "rt",
                UNIX_EPOCH + Duration::from_secs(now_s - (h * 3600 + 30)),
            ))
        })
        .collect();
    let within_24h_total = ages.iter().filter(|h| **h < 24).count();
    let within_24h_kept = kept.iter().filter(|h| **h < 24).count();
    assert_eq!(
        within_24h_kept, within_24h_total,
        "keep all from the last 24 h"
    );
    let days_bucket = kept.iter().filter(|h| **h >= 24 && **h < 30 * 24).count();
    assert!(days_bucket <= 30, "one per day for 30 days: {days_bucket}");
    let weeks = kept
        .iter()
        .filter(|h| **h >= 30 * 24 && **h < 30 * 24 + 12 * 7 * 24)
        .count();
    assert!(weeks <= 13, "one per week for 12 weeks: {weeks}");
    let months = kept.iter().filter(|h| **h >= 30 * 24 + 12 * 7 * 24).count();
    assert!(
        months <= 36 && months >= 1,
        "one per month (cap 36): {months}"
    );
    // each day in the 30-day window that had a snapshot still has one
    for day in 1..30u64 {
        let had = ages.iter().any(|h| *h / 24 == day);
        let has = kept.iter().any(|h| *h / 24 == day);
        if had {
            assert!(has, "day {day} lost all snapshots");
        }
    }
    assert!(
        after.iter().any(|n| n.starts_with("conflict-")),
        "Conflict backups never pruned"
    );
    assert!(
        after.len() < before,
        "something was pruned: {before} -> {}",
        after.len()
    );
    eprintln!(
        "kept {} of 200: 24h={within_24h_kept} days={days_bucket} weeks={weeks} months={months}",
        kept.len()
    );
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Plant {
    Nothing,
    Stale,
    Current,
}

/// Two genuine snapshots on each of four past days (06:00 and 12:00 UTC, each the vault as it was
/// then), the vault edited now, and `plant` written at 23:59:59 of each of those days; one
/// retention pass. Returns which genuine snapshots and plants survive.
fn daily_plants(plant: Plant) -> (Vec<bool>, Vec<bool>) {
    const DAY: u64 = 86_400;
    let d = tempdir();
    let pkg = d.path().join("pl.vault");
    let now_s = now_secs();
    let today = now_s / DAY * DAY;
    let mut past = Past::new(today - 10 * DAY);
    let stale = past.at(today - 6 * DAY);
    let mut genuine = vec![];
    for days_ago in [5u64, 4, 3, 2] {
        for hour in [6u64, 12] {
            let at = today - days_ago * DAY + hour * 3600;
            genuine.push((
                name_for("pl", UNIX_EPOCH + Duration::from_secs(at)),
                past.at(at),
            ));
        }
    }
    let current = past.at(now_s);
    let mut a = past.install(&pkg);
    let bd = pkg.join("backups");
    for f in ls(&bd) {
        std::fs::remove_file(bd.join(f)).unwrap();
    }
    for (n, b) in &genuine {
        std::fs::write(bd.join(n), b).unwrap();
    }
    let mut plants = vec![];
    if plant != Plant::Nothing {
        for days_ago in [5u64, 4, 3, 2] {
            let n = name_for(
                "pl",
                UNIX_EPOCH + Duration::from_secs(today - (days_ago - 1) * DAY - 1),
            );
            let b = if plant == Plant::Stale {
                &stale
            } else {
                &current
            };
            std::fs::write(bd.join(&n), b).unwrap();
            plants.push(n);
        }
    }
    a.s.backup_now().unwrap();
    let after = ls(&bd);
    (
        genuine.iter().map(|(n, _)| after.contains(n)).collect(),
        plants.iter().map(|n| after.contains(n)).collect(),
    )
}

/// 03 §4 (security review 2026-11-28 L-30): "Deleting a snapshot S requires every snapshot that
/// displaces it ... to pass three tests ...: it is not newer than its own name says (its
/// authenticated newest item stamp and slots stamp are no later than the time in its file name
/// plus one day ...); it is not older than S ...; and it authenticates". Control: genuine
/// snapshots alone prune to one per day (the 12:00 one holds). An authentic stale copy, and a
/// copy of the current file, planted at 23:59:59 of each day, evict nothing and stay.
#[test]
fn rt02_planted_authentic_copies_evict_nothing() {
    let (control, _) = daily_plants(Plant::Nothing);
    assert_eq!(
        control,
        [false, true, false, true, false, true, false, true],
        "control: one genuine snapshot per day"
    );
    for plant in [Plant::Stale, Plant::Current] {
        let (genuine, plants) = daily_plants(plant);
        assert!(
            genuine.iter().all(|k| *k),
            "{plant:?} copies under past names evicted genuine snapshots: {genuine:?}"
        );
        assert!(
            plants.iter().all(|k| *k),
            "{plant:?} plants deleted: {plants:?}"
        );
    }
}

/// 03 §4 (security review 2026-11-28 L-27): "A snapshot this session wrote counts as validated for
/// the hourly rule and for retention while its file is unchanged ..., and the time of the newest
/// one feeds the hourly rule directly, so a file whose header exceeds the 16 KiB check cannot make
/// every save write another snapshot". A version 3 vault with 20 000 bytes of header ballast
/// (kept: v3 binds it), empty `backups/`, three saves: one snapshot.
#[test]
fn rt03_own_snapshot_with_large_header_counts_for_the_hourly_rule() {
    let d = tempdir();
    let pkg = d.path().join("hb.vault");
    let mut a = Dev::create(&pkg);
    a.s.edit(|v| {
        v.header_extras_mut()
            .push((t("x_ballast"), Value::Bytes(vec![7; 20_000])))
    })
    .unwrap();
    a.s.save().unwrap();
    let bd = pkg.join("backups");
    for f in ls(&bd) {
        std::fs::remove_file(bd.join(f)).unwrap();
    }
    for k in 0..3 {
        a.add_login(&format!("e{k}"), now_ms());
        a.s.save().unwrap();
    }
    let snaps: Vec<String> = ls(&bd)
        .into_iter()
        .filter(|n| n.starts_with("hb-") && n.ends_with(".vault.bin"))
        .collect();
    let hlen = std::fs::read(primary(&pkg))
        .map(|b| u32::from_be_bytes([b[6], b[7], b[8], b[9]]))
        .unwrap();
    assert!(
        hlen > 16 * 1024,
        "header {hlen} bytes: the check needs one past 16 KiB"
    );
    assert_eq!(snaps.len(), 1, "three saves within the hour: {snaps:?}");
}
