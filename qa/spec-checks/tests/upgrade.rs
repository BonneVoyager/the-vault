//! UnlockedVault::upgrade_format (01 §9, 02) and version 1 / version 2 interplay in merge and
//! sync (03 §3, §5). Added 2026-10-31.
use spec_checks::dev::*;
use spec_checks::*;
use uuid::Uuid;
use vault_core::*;

const FPW: &str = FIXTURE_PW;

/// 03 §5 "title, favorite, tags (as one set) and icon are each merged by their own stamp" through
/// two SyncedVault handles: A renames the item, B sets favorite, both before any sync. After one
/// round each way (one save per side, then one pre-write merge back) both handles and the file
/// hold both edits and identical content; item modified_at may still differ by the +1 merge
/// bump, and is identical after a second round (03 §5 "within two merge rounds"). Both orders.
#[test]
fn u10_rename_and_favorite_converge_in_one_round() {
    let mut bad = vec![];
    for a_first in [true, false] {
        let d = tempdir();
        let pkg = d.path().join("pa.vault");
        let mut a = Dev::create(&pkg);
        let id = a.add_login("Original", now_ms());
        a.s.save().unwrap();
        let mut b = Dev::open(&pkg);
        let t = now_ms() + 1;
        a.s.edit(|v| v.update(id, t, |it| it.title = "Renamed on A".into()))
            .unwrap()
            .unwrap();
        b.s.edit(|v| v.update(id, t + 1, |it| it.favorite = true))
            .unwrap()
            .unwrap();
        let (first, second) = if a_first {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        first.s.save().unwrap();
        second.s.save().unwrap(); // merges first's file
        first.s.edit(|_| ()).unwrap();
        first.s.save().unwrap(); // merges second's file: one round each way
        let file = read_vault(&pkg);
        for (who, v) in [("A", a.v()), ("B", b.v()), ("file", &file)] {
            let it = v.get(id).unwrap();
            if !(it.favorite && it.title == "Renamed on A") {
                bad.push(format!(
                    "a_first={a_first} {who}: favorite={} title={:?}",
                    it.favorite, it.title
                ));
            }
        }
        // one round each way: identical content (titles, favorites, tags, icons, fields, markers)
        let no_ma = |v: &UnlockedVault| -> Vec<String> {
            snap_vault(v)
                .into_iter()
                .map(|l| {
                    let i = l.find("|ma=").unwrap();
                    let j = l[i..].find("|order=").unwrap() + i;
                    format!("{}{}", &l[..i], &l[j..])
                })
                .collect()
        };
        if no_ma(a.v()) != no_ma(b.v()) {
            bad.push(format!(
                "a_first={a_first}: content differs after one round each way"
            ));
        }
        // 03 §5 "Two devices converge within two merge rounds": the merge's +1 modified_at bump
        // settles on the second round, after which the full state (stamps included) is identical.
        let (first, second) = if a_first {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        second.s.edit(|_| ()).unwrap();
        second.s.save().unwrap();
        first.s.edit(|_| ()).unwrap();
        first.s.save().unwrap();
        if snap_vault(a.v()) != snap_vault(b.v()) {
            bad.push(format!(
                "a_first={a_first}: handles differ after two rounds:\n  A {:?}\n  B {:?}",
                snap_vault(a.v()),
                snap_vault(b.v())
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 2026-12-23 (removal of formats 1 to 4, package 4g): u11 at 5, the row "newer modified_at"
/// (the tie row breaks by device id, a format 4 rule format 5 replaced, design §4). 01 §4 "a
/// missing stamp reads as the item's modified_at"; 03 §5 title, favorite and tags are each merged
/// by their own stamp. An item of `v5-from-v1-basic.vault` (01 §9: "no per-attribute stamp") in two
/// copies at 5, written by the ledger under the fixture's key with different title, favorite and
/// tags and no attribute stamp: the copy with the greater `modified_at` supplies all three, in
/// both merge directions.
#[test]
fn u11_legacy_items_without_stamps_merge_as_a_block_at_5() {
    let b = fixture("v5-from-v1-basic.vault");
    let raw = split(&b);
    assert_eq!(raw.version, 5);
    let o = indep::open_file(&b, FPW);
    let (iid, ma, pt) = o.items[0].clone();
    for k in [
        "title_modified_at",
        "favorite_modified_at",
        "tags_modified_at",
        "icon_modified_at",
    ] {
        assert!(get(&pt, k).is_none(), "fixture item has no {k}");
    }
    let iid16: [u8; 16] = iid.as_slice().try_into().unwrap();
    let variant = |title: &str, fav: bool, tag: &str| {
        let mut p = pt.clone();
        set(&mut p, "title", t(title));
        set(&mut p, "favorite", Value::Bool(fav));
        set(&mut p, "tags", Value::Array(vec![t(tag)]));
        p
    };
    let open = |bytes: Vec<u8>| {
        LockedVault::parse(&bytes)
            .unwrap()
            .unlock(&pw(FPW))
            .unwrap()
    };
    let x = build_file(
        5,
        &raw.header,
        &o.vault_key,
        &[(iid16, ma, variant("X title", true, "x"))],
    );
    let y = build_file(
        5,
        &raw.header,
        &o.vault_key,
        &[(iid16, ma + 1_000, variant("Y title", false, "y"))],
    );
    let mut bad = vec![];
    for dir in ["x<-y", "y<-x"] {
        let (mut ours, theirs) = if dir == "x<-y" {
            (open(x.clone()), open(y.clone()))
        } else {
            (open(y.clone()), open(x.clone()))
        };
        ours.merge_from(&theirs).unwrap();
        let it = ours.get(Uuid::from_slice(&iid).unwrap()).unwrap();
        let got = (it.title.clone(), it.favorite, it.tags.clone());
        if got != ("Y title".to_string(), false, vec!["y".to_string()]) {
            bad.push(format!("{dir}: got {got:?}, want the whole block from Y"));
        }
        if version_of(&ours.serialize()) != 5 {
            bad.push(format!("{dir}: merged vault left 5"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
