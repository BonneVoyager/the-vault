//! Restore at format 5 (design §4 "Restore"): one test per rule, each ending in `check`
//! (every item in the normal form with its ids, and the saved file reads back equal).
//! In-crate, because the tests read ids and lineages. An id is compared, never printed.

use secrecy::ExposeSecret;

use super::fleet5::copy;
use super::format5_tests::{open, pw, secret, state, titled};
use super::lineage::tests::same;
use super::merge5_tests::identical;
use super::write5_tests::{check, field, five, fresh, history, marked, rev, values};
use super::*;
use crate::error::RestoreRefusal;
use crate::format::VALUE_ID_VERSION as V5;
use crate::item::{Field, FieldKind, HistoryTombstone};

const SAME: RestoreSource = RestoreSource::SameKey;
const T: Millis = 30_000;

#[test]
fn a_changed_value_gets_a_fresh_rev_that_descends_from_the_current_one() {
    let ((mut v, id, pass, _), backup) = (five(), five().0);
    v.set_field(id, pass, secret("x"), 20_000).unwrap();
    let (was, theirs) = (field(&v, id, pass), field(&backup, id, pass));
    let report = v.restore_content_from(&backup, SAME, T).unwrap();
    let now = field(&v, id, pass);
    assert!(report.restored == 1 && report.stamp == T && now.modified_at == T);
    // Neither the current id nor the backup's: the restore is a new write of the value.
    assert!(now.value.expose_secret() == "p3" && fresh(&now.rev));
    assert!(now.rev != was.rev && now.rev != theirs.rev);
    let lineage = [vec![(rev(&was), was.modified_at)], was.prior.clone()].concat();
    assert!(now.prior == lineage && lineage.len() == 2);
    // The value replaced: under its own id, at the restore stamp, the newest.
    assert!(history(&v, id, pass)[0] == ("x".to_owned(), T, rev(&was)));
    assert_eq!(values(&check(&v), id, pass), ["x", "p3", "p2", "p1"]);
}

#[test]
fn an_unchanged_value_keeps_its_rev_and_prior() {
    let ((mut v, id, pass, user), backup) = (five(), five().0);
    // Away and back: the backup's value under another id, with a lineage of two.
    v.set_field(id, pass, secret("x"), 20_000).unwrap();
    v.set_field(id, pass, secret("p3"), 21_000).unwrap();
    let (was, entries) = (v.items[&id].clone(), history(&v, id, pass));
    let report = v.restore_content_from(&backup, SAME, T).unwrap();
    assert!(report.unchanged == 1 && report.restored == 0);
    for f in [pass, user] {
        let (now, was) = (field(&v, id, f), was.field_by_id(f).unwrap());
        assert!(now.rev == was.rev && now.prior == was.prior && now.modified_at == T);
    }
    assert!(field(&v, id, pass).prior.len() == 2 && history(&v, id, pass) == entries);
    check(&v);
}

#[test]
fn a_field_the_vault_does_not_hold_starts_a_lineage_whatever_the_backup_carried() {
    let (mut v, id, _, user) = five();
    v.set_field(id, user, secret("u2"), 12_000).unwrap();
    let backup = open(&v.serialize());
    v.remove_field(id, user, 20_000).unwrap();
    v.restore_content_from(&backup, SAME, T).unwrap();
    let (now, theirs) = (field(&v, id, user), field(&backup, id, user));
    assert!(theirs.prior.len() == 1 && now.prior.is_empty());
    assert!(fresh(&now.rev) && now.rev != theirs.rev && now.value.expose_secret() == "u2");
    check(&v);
}

#[test]
fn a_value_replaced_under_a_marker_of_either_copy_is_recorded_under_a_fresh_rev() {
    for ours_holds in [true, false] {
        let ((mut v, id, pass, _), mut backup) = (five(), five().0);
        v.set_field(id, pass, secret("x"), 20_000).unwrap();
        let old = rev(&field(&v, id, pass));
        // A marker on the value in use, as a merge can leave it.
        let side = if ours_holds { &mut v } else { &mut backup };
        let item = side.items.get_mut(&id).unwrap();
        let (rev, removed_at) = (old.clone(), item.modified_at);
        item.removed_history_ids
            .push(HistoryTombstone { rev, removed_at });
        v.restore_content_from(&backup, SAME, T).unwrap();
        let (value, at, recorded) = history(&v, id, pass).remove(0);
        assert!(value == "x" && at == T && recorded != old && fresh(&Some(recorded)));
        assert!(field(&v, id, pass).prior[0] == (old.clone(), 20_000));
        assert!(marked(&v, id).iter().any(|m| m.0 == old));
        // The marker does not take it on the next read either.
        assert_eq!(values(&check(&v), id, pass)[0], "x");
    }
    // Our current rev names ANOTHER value in the union history (a planted entry): the
    // value replaced takes a fresh id, and one rev still names one entry.
    let ((mut v, id, pass, _), backup) = (five(), five().0);
    v.set_field(id, pass, secret("x"), 20_000).unwrap();
    let old = rev(&field(&v, id, pass));
    let mut planted = HistoryEntry::new(secret("q"), 20_000, Some(pass));
    planted.rev = Some(old.clone());
    v.items.get_mut(&id).unwrap().history.push(planted);
    v.restore_content_from(&backup, SAME, T).unwrap();
    let entries = history(&v, id, pass);
    let (value, at, recorded) = entries[0].clone();
    assert!(value == "x" && at == T && recorded != old && fresh(&Some(recorded)));
    assert!(entries.contains(&("q".to_owned(), 20_000, old)));
    let back = values(&check(&v), id, pass);
    assert!(back[0] == "x" && back.contains(&"q".to_owned()));
}

#[test]
fn tombstones_keep_the_whole_item_rules_and_a_copy_in_the_trash_counts_as_held() {
    let (mut v, login, pass, _) = five();
    let (bin, shell) = (titled(&v, "trashed").id, titled(&v, "stripped").id);
    let pin = v.items[&bin].fields[0].id;
    // The backup: `login` with a deleted record (two markers), `bin` in the trash.
    let gone = history(&v, login, pass).remove(1).2;
    v.remove_history_entry_by_rev(login, &gone, 11_000).unwrap();
    let backup = open(&v.serialize());
    // Since then: `bin` recovered and changed, `login` in the trash under another value,
    // one item more.
    v.recover(bin, 12_000).unwrap();
    v.set_field(bin, pin, secret("7"), 13_000).unwrap();
    v.set_field(login, pass, secret("x"), 14_000).unwrap();
    v.delete(login, 15_000).unwrap();
    let mut later = Item::new("later", Uuid::nil(), 16_000);
    let value = Field::new("f", FieldKind::Password, secret("n"), 16_000);
    later.fields.push(value);
    let later = v.insert(later, 16_000);
    v.set_field_named(later, "f", secret("m"), 17_000).unwrap();
    let before = copy(&v);
    let report = v.restore_content_from(&backup, SAME, T).unwrap();
    assert!(report.revived == 1 && report.trashed == 2 && report.restored == 0);
    // Ours in the trash, live in the backup: live again by the field rule of a live copy.
    let (was, now) = (field(&before, login, pass), field(&v, login, pass));
    assert!(!v.items[&login].is_deleted() && fresh(&now.rev) && now.rev != was.rev);
    assert!(now.prior[0] == (rev(&was), 14_000) && now.prior[1..] == was.prior[..]);
    assert_eq!(values(&v, login, pass), ["x", "p3", "p2"]);
    assert!(marked(&v, login) == marked(&backup, login) && marked(&v, login).len() == 2);
    // Live here, in the backup's trash: in the trash at `t`, the same field rule.
    let (was, now) = (field(&before, bin, pin), field(&v, bin, pin));
    assert!(v.items[&bin].is_trashed() && v.items[&bin].deleted_at == Some(T));
    assert!(now.value.expose_secret() == "1234" && now.prior[0] == (rev(&was), 13_000));
    assert_eq!(values(&v, bin, pin), ["7", "1234"]);
    // Not in the backup: `delete` at `t`, which touches no id, pair, entry or marker.
    assert!(v.items[&later].is_trashed() && same(&v.items[&later], &before.items[&later]));
    assert!(identical(&v.items[&shell], &before.items[&shell]));
    check(&v);
    // Stripped here, or not held at all: the backup's item under new value ids with no
    // lineage; its entries and markers come as they are, ids included.
    for absent in [false, true] {
        let mut v = copy(&before);
        v.delete_permanently(login, 18_000).unwrap();
        if absent {
            v.items.retain(|id, _| ![login, shell].contains(id));
        }
        assert!(v.restore_content_from(&backup, SAME, T).unwrap().revived == 1);
        let (item, theirs) = (&v.items[&login], &backup.items[&login]);
        let fields = || item.fields.iter().zip(&theirs.fields);
        assert!(fields().all(|(f, b)| fresh(&f.rev) && f.rev != b.rev && f.prior.is_empty()));
        assert!(fields().all(|(f, b)| f.value.expose_secret() == b.value.expose_secret()));
        assert!(history(&v, login, pass) == history(&backup, login, pass));
        assert!(marked(&v, login) == marked(&backup, login) && !item.is_deleted());
        // A shell only the backup holds is copied as it is.
        assert!(identical(&v.items[&shell], &backup.items[&shell]));
        check(&v);
    }
}

#[test]
fn a_second_restore_of_one_backup_moves_stamps_and_nothing_else() {
    let ((mut v, id, pass, _), backup) = (five(), five().0);
    v.set_field(id, pass, secret("x"), 20_000).unwrap();
    v.restore_content_from(&backup, SAME, T).unwrap();
    let once = v.items[&id].clone();
    let report = v.restore_content_from(&backup, SAME, T).unwrap();
    let twice = &v.items[&id];
    assert!(report.unchanged == 1 && report.restored == 0 && report.stamp == T + 1);
    // Every id, pair, entry and marker as the first restore left them, its record at
    // `t` included; the item and its fields are one stamp on.
    assert!(same(twice, &once) && history(&v, id, pass)[0].1 == T);
    assert!(twice.modified_at == T + 1 && twice.fields.iter().all(|f| f.modified_at == T + 1));
    check(&v);
}

// Package 4d (2026-12-22): siblings at 5 of the tests above that used the format 4 build,
// and of law 13 (`upgrade_laws5_tests::a_restore_wins_over_every_older_state_both_ways`,
// whose fleet started at 4), where the rule holds between vaults at 5. The originals die
// with formats 1 to 4; these stay.

/// [`an_entry_deleted_here_does_not_return_from_a_backup_at_5_or_below`], its backup at 5.
#[test]
fn at_5_an_entry_deleted_here_does_not_return_from_a_backup() {
    let backup = five().0;
    let (mut v, id, pass, _) = five();
    let gone = history(&v, id, pass).remove(0);
    v.remove_history_entry_by_rev(id, &gone.2, 20_000).unwrap();
    v.set_field(id, pass, secret("x"), 21_000).unwrap();
    v.restore_content_from(&backup, SAME, T).unwrap();
    assert!(gone.0 == "p2" && backup.items[&id].history.len() == 2);
    assert_eq!(values(&v, id, pass), ["x", "p3", "p1"]);
    assert!(marked(&v, id).contains(&(gone.2, 20_000)));
    check(&v);
}

/// [`a_backup_from_before_a_rotation_restores_under_its_gates_and_never_moves_the_header`]
/// with the rotation made at 5.
#[test]
fn at_5_a_backup_from_before_a_rotation_restores_under_its_gates_and_never_moves_the_header() {
    let ((mut v, id, pass, _), backup) = (five(), five().0);
    v.rotate_vault_key(&pw(), 9_000).unwrap();
    v.set_field(id, pass, secret("x"), 20_000).unwrap();
    let before = state(&v);
    let refused = Err(VaultError::RestoreRefused(RestoreRefusal::OtherKey));
    assert_eq!(v.restore_content_from(&backup, SAME, T), refused);
    assert!(state(&v) == before);
    let report = v.restore_content_from(&backup, RestoreSource::OtherKey, T);
    assert!(report.unwrap().restored == 1 && state(&v).0 == before.0);
    assert_eq!(values(&check(&v), id, pass), ["x", "p3", "p2", "p1"]);
}

/// Law 13's view of an item (`upgrade_laws5_tests::current`, copied).
type Current = (
    bool,
    String,
    bool,
    Vec<String>,
    Vec<(Uuid, FieldKind, String)>,
);

fn current(item: Option<&Item>) -> Option<Current> {
    let field = |f: &Field| (f.id, f.kind, f.value.expose_secret().clone());
    let fields = |i: &Item| i.fields.iter().map(field).collect();
    item.map(|i| {
        (
            i.is_deleted(),
            i.title.clone(),
            i.favorite,
            i.tags.clone(),
            fields(i),
        )
    })
}

/// `upgrade_laws5_tests::traceable`, copied: whether the pre-restore copy or the backup
/// holds every field of `p` or its removal marker.
fn traceable(p: &Item, known: [Option<&Item>; 2]) -> bool {
    let knows = |id: Uuid| {
        let marked = |i: &Item| i.removed_fields.iter().any(|m| m.id == id);
        known
            .iter()
            .flatten()
            .any(|i| i.field_by_id(id).is_some() || marked(i))
    };
    p.fields.iter().all(|f| knows(f.id))
}

fn merged(ours: &UnlockedVault, theirs: &UnlockedVault) -> UnlockedVault {
    let mut v = copy(ours);
    v.merge_from(theirs).unwrap();
    v
}

proptest::proptest! {
    #![proptest_config(super::merge5_tests::cases(32))]

    /// Law 13 on a fleet at 5 from the start (every device and every saved file at 5), the
    /// body of the original with its exemptions.
    #[test]
    fn at_5_a_restore_wins_over_every_older_state_both_ways(
        skew in proptest::prelude::any::<u64>(),
        walk in super::fleet5::steps(super::laws5_tests::ALL, 48),
    ) {
        use proptest::prelude::*;
        let mut fleet = super::fleet5::Fleet::at_five(3, skew);
        for step in &walk {
            fleet.step(step);
        }
        prop_assume!(!fleet.over_the_cap());
        let older: Vec<&UnlockedVault> =
            fleet.devices.iter().chain(fleet.saved.iter().map(|f| &f.vault)).collect();
        prop_assert!(older.iter().all(|v| v.header.format_version >= V5));
        for device in fleet.devices.iter().filter(|v| v.header.format_version >= V5) {
            for backup in fleet.saved.iter().map(|file| &file.vault) {
                let mut v = copy(device);
                v.restore_content_from(backup, RestoreSource::SameKey, T).unwrap();
                prop_assert!(super::laws5_tests::sound(&v), "law 13: a restore left an item unsettled");
                for (id, theirs) in &backup.items {
                    let shown = !theirs.is_deleted() || theirs.is_trashed();
                    let restored = current(v.items.get(id)) == current(Some(theirs));
                    prop_assert!(restored || !shown, "law 13: not the backup's values");
                    let (Some(was), Some(now)) = (device.items.get(id), v.items.get(id)) else {
                        continue;
                    };
                    for f in was.fields.iter().filter(|f| merge::keeps_history(f.kind) && shown) {
                        let changed = now.field_by_id(f.id).map(|g| g.value.expose_secret());
                        if changed.is_none_or(|g| g == f.value.expose_secret()) {
                            continue;
                        }
                        let newest = now.history.iter().find(|h| h.field_id == Some(f.id));
                        let at_t = newest.is_some_and(|h| {
                            h.replaced_at == now.modified_at
                                && h.value.expose_secret() == f.value.expose_secret()
                        });
                        prop_assert!(at_t, "law 13: the replaced value is not the newest");
                    }
                }
                let quiet = !copy(&v).merge_from(device).unwrap().changed();
                prop_assert!(quiet, "law 13: the state before the restore changed it");
                for p in &older {
                    let (into, from) = (merged(&v, p), merged(p, &v));
                    for item in v.items.values().filter(|i| i.modified_at >= T) {
                        let known = [device.items.get(&item.id), backup.items.get(&item.id)];
                        if p.items.get(&item.id).is_some_and(|i| !traceable(i, known)) {
                            continue;
                        }
                        let (want, id) = (current(Some(item)), &item.id);
                        let kept = current(into.items.get(id)) == want
                            && current(from.items.get(id)) == want;
                        prop_assert!(kept, "law 13: an older state undid the restore");
                    }
                }
            }
        }
    }
}
