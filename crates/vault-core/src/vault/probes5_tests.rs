//! The probes of format 5 (`docs/format-5-design.md` §5, its ten rows; the first review's
//! C1-C3, W1, W2; the second review's W1, W4; the prototype's additions): each a plain
//! script of named devices on the `login` item of one base vault, run through the real
//! calls and then merged in every order. Where the result is a limit of §8 the probe pins
//! it under its sentence. In-crate, because a vault at 5 exists only here. An id is
//! compared, never printed; a message names devices and files only.

use std::collections::BTreeMap;

use secrecy::ExposeSecret;

use super::fleet5::{copy, reopen};
use super::format5_tests::{pw, secret, state, titled};
use super::laws5_tests::sound;
use super::write5_tests::{five, four, history, marked, values};
use super::*;
use crate::format::VALUE_ID_VERSION as V5;
use crate::item::{Field, FieldKind, Rev};

const G: [&str; 11] = [
    "g0", "g1", "g2", "g3", "g4", "g5", "g6", "g7", "g8", "g9", "g10",
];

/// Named devices and saved files on one base vault (`write5_tests`: its format 4 file, or
/// that vault upgraded at 10,000), each device under its own id.
struct Script {
    vaults: BTreeMap<&'static str, UnlockedVault>,
    id: Uuid,
    /// The password (`P`) and the text field (`U`) of `login`.
    f: [Uuid; 2],
}

fn field_mut(item: &mut Item, id: Uuid) -> &mut Field {
    item.fields.iter_mut().find(|f| f.id == id).unwrap()
}

impl Script {
    fn new(names: &[&'static str], at_5: bool) -> Self {
        let base = if at_5 { five().0 } else { four() };
        let login = titled(&base, "login");
        let (id, f) = (login.id, [login.fields[0].id, login.fields[1].id]);
        let mut vaults = BTreeMap::new();
        for (n, name) in names.iter().enumerate() {
            let mut v = copy(&base);
            v.set_device_id(Uuid::from_u128(0xA0 + n as u128));
            vaults.insert(*name, v);
        }
        Script { vaults, id, f }
    }

    /// Steps split by `;`, each `who[@clock] verb args`, a field `P` or `U`: `set F value`,
    /// `rename F name`, `kind F password|pin|text`, `title t`, `delete F value` (the field's
    /// entry of that value: by rev at 5, by stamp below), `clear`, `trash`,
    /// `upgrade`, `save file` (the vault as its file reads back), `restore name`, `take
    /// name` (a device as it is now, or a file).
    fn run(&mut self, steps: &'static str) -> &mut Self {
        for step in steps.split(';') {
            let mut words = step.split_whitespace();
            let (who, verb) = (words.next().unwrap(), words.next().unwrap());
            let (who, at) = who
                .split_once('@')
                .map_or((who, 0), |(d, t)| (d, t.parse().unwrap()));
            let arg: Vec<&'static str> = words.collect();
            let (id, f) = (self.id, self.f[usize::from(arg.first() == Some(&"U"))]);
            let peer = (["take", "restore"].contains(&verb)).then(|| copy(&self.vaults[arg[0]]));
            if verb == "save" {
                let saved = reopen(&self.vaults[who]);
                self.vaults.insert(arg[0], saved);
                continue;
            }
            let v = self.vaults.get_mut(who).unwrap();
            let done = match verb {
                "set" => v.set_field(id, f, secret(arg[1]), at),
                "rename" => v.update(id, at, |i| field_mut(i, f).name = arg[1].into()),
                "kind" => {
                    let kind = match arg[1] {
                        "password" => FieldKind::Password,
                        "pin" => FieldKind::Pin,
                        _ => FieldKind::Text,
                    };
                    v.update(id, at, |i| field_mut(i, f).kind = kind)
                }
                "title" => v.update(id, at, |i| i.title = arg[0].into()),
                "delete" => {
                    let of = |h: &&HistoryEntry| {
                        h.field_id == Some(f) && h.value.expose_secret() == arg[1]
                    };
                    let entry = v.items[&id].history.iter().find(of).unwrap();
                    match (entry.rev.clone(), entry.replaced_at) {
                        (Some(rev), _) => v.remove_history_entry_by_rev(id, &rev, at),
                        (None, replaced_at) => v.remove_history_entry(id, replaced_at, at),
                    }
                }
                "clear" => v.clear_history(id, at),
                "trash" => v.delete(id, at),
                "upgrade" => v.upgrade_format_to(V5, &pw(), at),
                "restore" => v
                    .restore_content_from(&peer.unwrap(), RestoreSource::SameKey, at)
                    .map(drop),
                "take" => v.merge_from(&peer.unwrap()).map(|_| ()),
                _ => unreachable!("{verb}"),
            };
            done.unwrap();
        }
        self
    }

    /// `values` written by `who` to the field `n` (0 or 1), one a millisecond from `from`.
    fn writes(&mut self, who: &str, n: usize, values: &[&str], from: Millis) -> &mut Self {
        let (id, f, v) = (self.id, self.f[n], self.vaults.get_mut(who).unwrap());
        for (at, value) in (from..).zip(values) {
            v.set_field(id, f, secret(value), at).unwrap();
        }
        self
    }

    /// The named vaults merged in every order (all of them up to six names, past that the
    /// rotations both ways), on fresh copies: the first takes in the others one after the
    /// other. Each result is sound and goes to `check` with its order; all are returned.
    fn every_order<C>(&self, names: &[&'static str], mut check: C) -> Vec<UnlockedVault>
    where
        C: FnMut(&[&str], &mut UnlockedVault),
    {
        let n = names.len();
        let mut orders: Vec<Vec<usize>> = vec![vec![]];
        for _ in 0..n.min(7) {
            let longer = |o: &Vec<usize>| {
                let free = (0..n).filter(|i| !o.contains(i));
                free.map(|i| [&o[..], &[i]].concat()).collect::<Vec<_>>()
            };
            orders = orders.iter().flat_map(longer).collect();
        }
        if n > 6 {
            let turn = |k: usize, d: usize| (0..n).map(|i| (k + d * i) % n).collect();
            orders = (0..n).flat_map(|k| [turn(k, 1), turn(k, n - 1)]).collect();
        }
        let mut results = Vec::new();
        for order in orders {
            let order: Vec<&str> = order.iter().map(|&i| names[i]).collect();
            let mut merged = copy(&self.vaults[order[0]]);
            for name in &order[1..] {
                merged.merge_from(&self.vaults[name]).unwrap();
            }
            assert!(sound(&merged), "{order:?}");
            check(&order, &mut merged);
            results.push(merged);
        }
        results
    }

    /// Whether `m` takes in each named vault, every one of them, without a change.
    fn quiet(&self, m: &mut UnlockedVault, names: &[&str]) -> bool {
        let changed = |n: &&&str| m.merge_from(&self.vaults[**n]).unwrap().changed();
        names.iter().filter(changed).count() == 0
    }

    /// The password's rev, its current value and its history values, newest first.
    fn rev(&self, v: &UnlockedVault) -> Option<Rev> {
        v.items[&self.id]
            .field_by_id(self.f[0])
            .unwrap()
            .rev
            .clone()
    }

    fn now(&self, v: &UnlockedVault) -> String {
        let field = v.items[&self.id].field_by_id(self.f[0]).unwrap();
        field.value.expose_secret().clone()
    }

    fn kept(&self, v: &UnlockedVault) -> Vec<String> {
        values(v, self.id, self.f[0])
    }
}

fn count(values: &[String], value: &str) -> usize {
    values.iter().filter(|v| *v == value).count()
}

fn has(values: &[String], value: &str) -> bool {
    count(values, value) > 0
}

/// Row 1, finding 46: a value deleted from history does not come back from a device that
/// holds it as its current value or as an entry; also where the deleting device had only
/// renamed the field, or changed its kind, before its write.
#[test]
fn row_1_a_deleted_value_does_not_return_from_a_stale_device() {
    for first in "a@19000 title t|a@19000 rename P pw|a@19000 kind P pin".split('|') {
        let mut s = Script::new(&["a", "stale", "synced"], true);
        s.run(first);
        s.run("a@20000 set P p4; synced take a; a@21000 delete P p3");
        s.every_order(&["a", "stale", "synced"], |o, m| {
            assert!(s.now(m) == "p4" && s.kept(m) == ["p2", "p1"], "{o:?}");
        });
    }
}

/// Row 2, finding 46b and the first review's C1: a conflict loser does not land on the
/// marker of another entry, at 5 and across the upgrade (deleted at 4: a legacy stamp
/// equal to the stamp of both writes). At one stamp the greater rev wins, in both orders.
#[test]
fn row_2_a_conflict_loser_is_not_swallowed_by_another_entrys_marker() {
    for (at_5, b_upgrades) in [(true, false), (false, false), (false, true)] {
        let mut s = Script::new(&["a", "b"], at_5);
        s.run("a@20000 set P p4; a@21000 delete P p3; a@30000 upgrade; b@20000 set P p5");
        if b_upgrades {
            s.run("b@31000 upgrade");
        }
        let results = s.every_order(&["a", "b"], |o, m| {
            let loser = if s.now(m) == "p4" { "p5" } else { "p4" };
            assert!(has(&s.kept(m), loser) && !has(&s.kept(m), "p3"), "{o:?}");
        });
        assert!(s.now(&results[0]) == s.now(&results[1]));
    }
}

/// Row 3, both L-58 schedules: a loser is kept although ten later entries of the item come
/// in the same merge, on its own field or on another, also with a stale third device. A
/// fourth device that took B's first value is a pin of §8 "A value leaves the history when
/// ten other entries of its own field rank above it": where A meets it before B, `x` is
/// recorded when that value beat it (20,001), and B's ten later entries of the field rank
/// above it in the last merge, so the order decides.
#[test]
fn row_3_a_conflict_loser_is_not_cut_by_ten_later_entries_of_the_same_merge() {
    for n in [0, 1] {
        let mut s = Script::new(&["a", "b", "stale", "between"], true);
        s.run("a@20000 set P x; b@20001 set P p4; between take b; b@20002 kind U pin");
        s.writes("b", n, &G[..10], 20_003);
        s.every_order(&["a", "b", "stale", "between"], |o, m| {
            let at = |d: &str| o.iter().position(|x| *x == d).unwrap();
            let cut = n == 0 && at("a") < at("b") && at("between") < at("b");
            let full = values(m, s.id, s.f[n]).len() == HISTORY_CAP;
            assert!(has(&s.kept(m), "x") != cut && full, "{o:?}");
        });
    }
}

/// Row 4 and the first review's C2: every file a device saved, merged again into any
/// merge of the devices' final states, changes nothing and restamps nothing.
#[test]
fn row_4_an_earlier_saved_state_merged_again_is_a_no_op() {
    let mut s = Script::new(&["a", "b"], true);
    s.run("a save f1; a@20000 set P p4; b@20500 set P p5; a save f2; a take b; a save f3");
    s.run("b@21000 rename U name; b take a; b@22000 delete P p4; b@22500 clear; b save f4");
    s.run("a@23000 set U u2; a take b; a save f5");
    s.every_order(&["a", "b"], |o, m| {
        for file in ["f1", "f2", "f3", "f4", "f5"] {
            let before = state(m);
            let quiet = !m.merge_from(&s.vaults[file]).unwrap().changed();
            assert!(quiet && state(m) == before, "{o:?} {file}");
        }
    });
}

/// Three devices that wrote the password, the title and the text field's name, each at
/// one stamp: the ties of rows 5 and 7.
fn ties() -> Script {
    let mut s = Script::new(&["a", "b", "c"], true);
    s.run("a@20000 set P p4; a@20000 title a; a@20000 rename U a");
    s.run("b@20000 set P p5; b@20000 title b; b@20000 rename U b");
    s.run("c@20000 set P p6; c@20000 title c; c@20000 rename U c");
    s
}

/// Row 5: a merge result takes in itself and each of its inputs without a change.
#[test]
fn row_5_merging_the_same_file_twice_changes_nothing_ties_included() {
    let s = ties();
    s.every_order(&["a", "b", "c"], |o, m| {
        let again = copy(m);
        assert!(!m.merge_from(&again).unwrap().changed(), "{o:?}");
        assert!(s.quiet(m, &["a", "b", "c"]), "{o:?}");
    });
}

/// Row 6: `laws5_tests::eleven_and_fifteen_losers_of_one_field_leave_the_same_ten_everywhere`
/// settles the fleets; here eleven losers in 22 orders (11! are too many). Each keeps ten
/// and takes every input in again quietly. Which ten differs between orders, pinned (§8:
/// "ten are kept and every device ends with the same ten, but which ten depends on the
/// order of merges").
#[test]
fn row_6_eleven_losers_keep_ten_in_every_order() {
    let names = ["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"];
    let mut s = Script::new(&names, true);
    for (n, who) in names.into_iter().enumerate() {
        s.writes(who, 0, &G[n..=n], 20_000 + n as u64 % 3);
    }
    let results = s.every_order(&names, |o, m| {
        assert!(
            s.kept(m).len() == HISTORY_CAP && s.quiet(m, &names),
            "{o:?}"
        );
    });
    let kept: Vec<_> = results.iter().map(|m| s.kept(m)).collect();
    assert!(results.len() == 22 && kept.iter().any(|k| *k != kept[0]));
}

/// Row 7 and the first review's W1: at one stamp all six orders agree on current values
/// and attributes and the greater rev wins the field; also for two tombstones at one
/// stamp. The prototype's restamp rule: both directions of a pair give the same bytes.
#[test]
fn row_7_ties_at_one_stamp_end_the_same_in_every_order() {
    let shown = |v: &UnlockedVault| {
        let field = |f: &Field| (f.name.clone(), f.kind, f.value.expose_secret().clone());
        let fields = |i: &Item| i.fields.iter().map(|f| (field(f), f.rev.clone())).collect();
        let item = |i: &Item| (i.is_deleted(), i.title.clone(), i.favorite, i.tags.clone());
        let all = v.items.values().map(|i| (item(i), fields(i)));
        all.collect::<Vec<(_, Vec<_>)>>()
    };
    let s = ties();
    let greatest = ["a", "b", "c"]
        .map(|d| s.rev(&s.vaults[d]))
        .into_iter()
        .max();
    let all = s.every_order(&["a", "b", "c"], |o, m| {
        assert!(Some(s.rev(m)) == greatest, "{o:?}")
    });
    assert!(all.iter().all(|m| shown(m) == shown(&all[0])));
    let pair = s.every_order(&["a", "b"], |_, _| {});
    assert!(state(&pair[0]) == state(&pair[1]));
    let mut s = Script::new(&["a", "b", "c"], true);
    s.run("a@19000 title x; a@20000 trash; b@19000 set P p4; b@20000 trash");
    let all = s.every_order(&["a", "b", "c"], |o, m| {
        assert!(m.items[&s.id].is_deleted(), "{o:?}")
    });
    assert!(all.iter().all(|m| shown(m) == shown(&all[0])));
}

/// Row 8 (P4): equal entries of two fields at one stamp stay two entries.
#[test]
fn row_8_equal_entries_of_two_fields_do_not_collapse() {
    let mut s = Script::new(&["a", "b"], true);
    s.run("b@19000 kind U password");
    s.writes("b", 1, &["same", "z"], 20_000);
    s.writes("a", 0, &["same", "z"], 20_000);
    s.every_order(&["a", "b"], |o, m| {
        let same = |n: usize| count(&values(m, s.id, s.f[n]), "same");
        assert!(same(0) == 1 && same(1) == 1, "{o:?}");
    });
}

/// Row 9 (the L-63 residual): the value a restore replaces is recorded at the restore
/// stamp, among the newest, also against ten entries another device wrote after it.
#[test]
fn row_9_the_value_a_restore_replaces_is_kept_and_newest() {
    let mut s = Script::new(&["a", "b"], true);
    s.run("a save backup; a@20000 set P x; b take a");
    s.writes("b", 0, &G[..10], 21_000);
    s.run("a@30000 restore backup");
    s.every_order(&["a", "b"], |o, m| {
        let h = history(m, s.id, s.f[0]);
        let newest = h.iter().any(|e| e.0 == "x" && e.1 == 30_000) && h[0].1 == 30_000;
        let full = h.len() == HISTORY_CAP;
        assert!(newest && full && s.now(m) == "p3", "{o:?}");
    });
}

/// The first review's C3: a rename keeps the rev, so a value deleted before it stays
/// deleted against a device that holds its record and one that holds it as current.
#[test]
fn c3_a_rename_mints_no_rev_and_a_value_deleted_before_it_stays_deleted() {
    let mut s = Script::new(&["a", "b", "stale"], true);
    s.run("a@20000 set P p4; b take a; a@21000 delete P p3");
    let before = s.rev(&s.vaults["a"]);
    s.run("a@22000 rename P pw");
    assert!(s.rev(&s.vaults["a"]) == before);
    s.every_order(&["a", "b", "stale"], |o, m| {
        assert!(s.kept(m) == ["p2", "p1"], "{o:?}")
    });
}

/// The first review's W2 (§6): a value deleted after the upgrade does not return from a
/// pre-upgrade file where it is the current value; for a record derived before the
/// upgrade (`p2`), through the field-form marker its deletion adds.
#[test]
fn w2_a_value_deleted_after_the_upgrade_does_not_return_as_a_pre_upgrade_current_value() {
    for value in ["p3", "p2"] {
        let b = if value == "p3" {
            "b@15000 title b"
        } else {
            "b@15000 set P p2"
        };
        let delete = if value == "p3" {
            "a@21000 delete P p3"
        } else {
            "a@21000 delete P p2"
        };
        let mut s = Script::new(&["a", "b"], false);
        s.run(b);
        s.run("a@10000 upgrade; a@20000 set P p4");
        s.run(delete);
        s.every_order(&["a", "b"], |o, m| {
            assert!(s.now(m) == "p4" && !has(&s.kept(m), value), "{o:?}");
        });
    }
}

/// The second review's W1: a value current again under a deletion marker (a stale rename
/// won the field) is recorded under a fresh rev when replaced, and stays. Pin of §8 "Two
/// devices that each replace the same value under a deletion marker leave two entries of
/// that value".
#[test]
fn second_w1_a_value_replaced_under_a_marker_is_recorded_and_kept() {
    let mut s = Script::new(&["a", "stale"], true);
    s.run("a@20000 set P p4; a@21000 delete P p3; stale@22000 rename P pw");
    let (id, p) = (s.id, s.f[0]);
    let results = s.every_order(&["a", "stale"], |o, m| {
        let old = s.rev(m).unwrap();
        let under = marked(m, id).iter().any(|k| k.0 == old);
        assert!(s.now(m) == "p3" && under, "{o:?}");
        let mut later = copy(m);
        later.set_field(id, p, secret("p5"), 23_000).unwrap();
        later.merge_from(&s.vaults["a"]).unwrap();
        later.merge_from(&s.vaults["stale"]).unwrap();
        let entries = history(&later, id, p);
        let fresh = entries.iter().any(|e| e.0 == "p3" && e.2 != old);
        assert!(fresh && has(&s.kept(&later), "p4"), "{o:?}");
    });
    let (mut one, mut two) = (copy(&results[0]), copy(&results[1]));
    one.set_field(id, p, secret("p6"), 24_000).unwrap();
    two.set_field(id, p, secret("p7"), 24_000).unwrap();
    one.merge_from(&two).unwrap();
    assert!(count(&s.kept(&one), "p3") == 2);
}

/// The second review's W4: five replayed pre-upgrade files push no genuine entry out (a
/// derived copy is recorded at its own stamp), in all 720 orders. Taken in again, a file
/// adds nothing to the history; where it met the others at format 4 first (no `prior`
/// holds its value) it restamps the item once (§6 "A pre-upgrade file can also restamp an
/// item once, through `prior` alone"); a second pass is quiet. Pin of §8 "Several
/// pre-upgrade files that each bring a value the vault has no record of can push derived
/// (pre-upgrade) entries out of the ten; genuine entries are not pushed out" (with four
/// genuine entries, `p2` and `p1` go).
#[test]
fn second_w4_pre_upgrade_files_push_no_genuine_entry_out() {
    let names = ["a", "q1", "q2", "q3", "q4", "q5"];
    for genuine in [10, 4] {
        let mut s = Script::new(&names, false);
        s.run("q1@15001 set P q1; q2@15002 set P q2; q3@15003 set P q3");
        s.run("q4@15004 set P q4; q5@15005 set P q5; a@10000 upgrade");
        s.writes("a", 0, &G[..=genuine], 20_000);
        s.every_order(&names, |o, m| {
            let kept = s.kept(m);
            let derived_gone = genuine == 10 || !has(&kept, "p2") && !has(&kept, "p1");
            let all_genuine = G[..genuine].iter().all(|g| has(&kept, g));
            let full = kept.len() == HISTORY_CAP;
            assert!(all_genuine && derived_gone && full, "{o:?}");
            s.quiet(m, &names);
            assert!(s.quiet(m, &names) && s.kept(m) == kept, "{o:?}");
        });
    }
}
