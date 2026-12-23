//! Format version 5 (2026-12-22, format 5 package 7b): checks of the format 5 rules written from
//! `docs/format-5-design.md` (revision 3, approved; §2 to §8), 01 §1, §7, §9, 02 (`upgrade_format`,
//! `try_insert`, `is_current_value`, `remove_history_entry_by_rev`, the merge refusal
//! `StaleKeyEpoch`, `restore_content_from`), 03 §4 restore, §5 "Key epoch" (and two rules of
//! files below 5, removed with them on 2026-12-23), and the owner decisions recorded with them (two tombstones merge to the later
//! `deleted_at`; an attachment both sides hold is the item winner's copy; the §6 rule that a
//! pre-upgrade record of a deleted value is dropped). Public APIs only: vault-core, vault-sync,
//! the `vault` CLI; the independent decoder of `src/lib.rs` reads ids out of a file to prove
//! that no output shows one.
//!
//! The review of package 4 moved m03, m05 and hc7_11 to hc7_22 to vaults at version 4; their
//! twins at 5 are `f5_14`, `f5_19` to `f5_29`. A tie at 5 falls to a random id, so no check here
//! says WHICH side wins a tie, only that both merge orders agree. A `Rev` or a value is never
//! printed: ids are compared with `==` and failures name the case.
//!
//! A passing check shows the behaviour on these inputs only.
use rand::{Rng, SeedableRng};
use secrecy::ExposeSecret;
use spec_checks::*;
use std::path::{Path, PathBuf};
use uuid::Uuid;
use vault_core::*;

const P: &str = "ledger 1222 format five";
const T0: u64 = 1_700_000_000_000;
type V = UnlockedVault;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn v5() -> V {
    V::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4())
}
fn open(b: &[u8], p: &str) -> Result<V, VaultError> {
    LockedVault::parse(b).and_then(|l| l.unlock(&pw(p)))
}
/// A device's copy of `v`, fresh from unlock (the merge contract), under `dev`.
fn copy_as(v: &V, dev: Uuid) -> V {
    let l = LockedVault::parse(&v.serialize()).unwrap();
    l.unlock_with_key(&v.export_vault_key(), dev).unwrap()
}
fn fresh(v: &V) -> V {
    copy_as(v, v.device_id())
}
fn merged(a: &V, b: &V) -> V {
    let mut x = fresh(a);
    x.merge_from(&fresh(b)).unwrap();
    x
}
/// Both merge orders, named.
fn orders(a: &V, b: &V) -> [(&'static str, V); 2] {
    [("A<-B", merged(a, b)), ("B<-A", merged(b, a))]
}
fn agree(m: &[(&str, V); 2]) -> bool {
    same(&m[0].1, &m[1].1)
}
fn dev(n: u8) -> Uuid {
    Uuid::from_bytes([n; 16])
}
fn malformed<T>(r: Result<T, VaultError>) -> bool {
    matches!(r, Err(VaultError::Malformed(_)))
}
/// `v` gains a login (username "u0", password "p0", both at `T0`); (item id, password field id).
fn login(v: &mut V) -> (Uuid, Uuid) {
    let mut it = Item::new("site", v.device_id(), T0);
    let u = Field::new("username", FieldKind::Text, pw("u0"), T0);
    let f = Field::new("password", FieldKind::Password, pw("p0"), T0);
    let fid = f.id;
    it.fields.extend([u, f]);
    (v.insert(it, T0), fid)
}
fn base(mut v: V) -> (V, Uuid, Uuid) {
    let (id, fid) = login(&mut v);
    (v, id, fid)
}
fn set(v: &mut V, id: Uuid, fid: Uuid, val: &str, at: u64) {
    v.set_field(id, fid, pw(val), at).unwrap();
}
fn edit(v: &mut V, id: Uuid, at: u64, f: impl FnOnce(&mut Item)) {
    v.update(id, at, f).unwrap();
}
fn rename(v: &mut V, id: Uuid, fid: Uuid, at: u64) {
    edit(v, id, at, |i| {
        let f = i.fields.iter_mut().find(|f| f.id == fid).unwrap();
        f.name = format!("renamed {at}");
    });
}
/// Deletes the history entry holding `val` by its id.
fn del(v: &mut V, id: Uuid, val: &str, at: u64) {
    let r = entry(v, id, val).rev.unwrap();
    v.remove_history_entry_by_rev(id, &r, at).unwrap();
}
fn value(v: &V, id: Uuid, fid: Uuid) -> String {
    let f = v.get(id).and_then(|i| i.field_by_id(fid));
    f.map(|f| f.value.expose_secret().to_string())
        .unwrap_or_default()
}
fn hist(v: &V, id: Uuid) -> Vec<String> {
    let h = v.get(id).map(|i| i.history.clone()).unwrap_or_default();
    h.iter()
        .map(|h| h.value.expose_secret().to_string())
        .collect()
}
fn has(v: &V, id: Uuid, val: &str) -> bool {
    hist(v, id).iter().any(|x| x == val)
}
fn kept(v: &V, id: Uuid, fid: Uuid, val: &str) -> bool {
    value(v, id, fid) == val || has(v, id, val)
}
fn entry(v: &V, id: Uuid, val: &str) -> HistoryEntry {
    let it = v.get(id).unwrap();
    let e = it.history.iter().find(|h| h.value.expose_secret() == val);
    e.expect("an entry of that value").clone()
}
fn rev_of(v: &V, id: Uuid, fid: Uuid) -> Option<Rev> {
    v.get(id)?.field_by_id(fid)?.rev.clone()
}
fn titles(v: &V) -> Vec<String> {
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}
/// What `snap_vault` does not show: item `device_id`, field `rev` and `prior`, entry ids and id
/// markers; compared with `==`, never printed.
type FieldIds = Vec<(Uuid, Option<Rev>, Vec<(Rev, u64)>)>;
type Ids = (Uuid, Uuid, FieldIds, Vec<Option<Rev>>);
fn ids(v: &V) -> Vec<(Ids, Vec<HistoryTombstone>)> {
    let mut out: Vec<_> = v
        .items_including_deleted()
        .map(|i| {
            let mut f: Vec<_> = i
                .fields
                .iter()
                .map(|f| (f.id, f.rev.clone(), f.prior.clone()))
                .collect();
            f.sort_by_key(|x| x.0);
            let h = i.history.iter().map(|h| h.rev.clone()).collect();
            ((i.id, i.device_id, f, h), i.removed_history_ids.clone())
        })
        .collect();
    out.sort_by_key(|x| x.0.0);
    out
}
fn same(a: &V, b: &V) -> bool {
    snap_vault(a) == snap_vault(b) && ids(a) == ids(b)
}
fn all_have_ids(v: &V) -> bool {
    v.items_including_deleted().all(|i| {
        i.fields.iter().all(|f| f.rev.is_some()) && i.history.iter().all(|h| h.rev.is_some())
    })
}
/// Every value id a file holds (field `rev`, `prior` ids, entry `rev`, id markers), read by the
/// ledger's own decoder, and how many fields and entries lack a 16-byte `rev`.
fn ids_in_file(bytes: &[u8], password: &str) -> (Vec<Vec<u8>>, usize) {
    let o = indep::open_file(bytes, password);
    let (mut out, mut missing) = (vec![], 0);
    let list = |m: &Value, k: &str| {
        get(m, k)
            .and_then(|v| v.as_array().cloned())
            .unwrap_or_default()
    };
    for (_, _, plain) in &o.items {
        for m in list(plain, "fields")
            .iter()
            .chain(list(plain, "history").iter())
        {
            match get(m, "rev").and_then(|r| r.as_bytes()) {
                Some(r) if r.len() == 16 => out.push(r.clone()),
                _ => missing += 1,
            }
            out.extend(
                list(m, "prior")
                    .iter()
                    .map(|p| bytes_of(&p.as_array().unwrap()[0])),
            );
        }
        out.extend(
            list(plain, "removed_history_ids")
                .iter()
                .map(|m| bytes_of(get(m, "rev").unwrap())),
        );
    }
    (out, missing)
}
/// Whether `out` holds any of `ids` as raw bytes, hex (either case) or a UUID string.
fn shows_an_id(out: &[u8], ids: &[Vec<u8>]) -> bool {
    let has = |n: &[u8]| out.windows(n.len()).any(|w| w == n);
    ids.iter().any(|r| {
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let u = Uuid::from_slice(r).unwrap().hyphenated().to_string();
        let forms = [hex.clone(), hex.to_uppercase(), u.clone(), u.to_uppercase()];
        has(r) || forms.iter().any(|f| has(f.as_bytes()))
    })
}

// ---------------------------------------------------------------------------------------------
// Versions (01 §1, §9 "Version 5 is the only format"; design §6 "Rules by version")
// ---------------------------------------------------------------------------------------------

/// 01 §1: new vaults are written at 5; the ledger's own decoder opens one (the version is in every
/// AAD, design §2) and finds a 16-byte `rev` on every field and entry (design §3 "required").
#[test]
fn f5_01_create_writes_version_5_with_an_id_on_every_value() {
    let (mut v, id, fid) = base(v5());
    set(&mut v, id, fid, "p1", T0 + 1_000);
    let b = v.serialize();
    assert_eq!((version_of(&b), v.header().format_version), (5, 5));
    let (found, missing) = ids_in_file(&b, P);
    assert!(missing == 0 && found.len() >= 4, "missing {missing}");
    assert!(all_have_ids(&open(&b, P).unwrap()));
}

/// 01 §1, §9: a reader refuses a version it does not know; this build knows 1 to 5.
#[test]
fn f5_05_versions_above_5_are_refused() {
    let raw = split(&base(v5()).0.serialize());
    for ver in [6u16, 7, 255, 65535] {
        let r = LockedVault::parse(&join(ver, &raw.header, &raw.body));
        let ok = matches!(r, Err(VaultError::UnsupportedVersion(n)) if n == ver);
        assert!(ok, "version {ver} not refused as unsupported");
    }
    assert!(LockedVault::parse(&join(0, &raw.header, &raw.body)).is_err());
}

// ---------------------------------------------------------------------------------------------
// Value ids (design §2, §3, §4 "Writes", §7 importers; 02 `is_current_value`)
// ---------------------------------------------------------------------------------------------

/// Design §4 "Writes": a value change gives a new `rev` and puts the old one in `prior`; a
/// password's entry carries the OLD rev; a rename keeps `rev`; setting the value a field already
/// has changes nothing in `rev` and records nothing; a value set again later is a new value; a
/// text field's change records nothing.
#[test]
fn f5_06_rev_changes_exactly_when_the_value_changes() {
    let (mut v, id, fid) = base(v5());
    let r0 = rev_of(&v, id, fid).unwrap();
    set(&mut v, id, fid, "p1", T0 + 1_000);
    let r1 = rev_of(&v, id, fid).unwrap();
    assert!(r1 != r0, "a value change kept the rev");
    let prior = v.get(id).unwrap().field_by_id(fid).unwrap().prior.clone();
    assert!(prior.iter().any(|(r, _)| *r == r0), "old rev not in prior");
    let ok = entry(&v, id, "p0").rev == Some(r0.clone());
    assert!(ok, "entry not under the old rev");
    rename(&mut v, id, fid, T0 + 2_000);
    let ok = rev_of(&v, id, fid) == Some(r1.clone());
    assert!(ok, "a rename changed the rev");
    let n = hist(&v, id).len();
    set(&mut v, id, fid, "p1", T0 + 3_000);
    let ok = rev_of(&v, id, fid) == Some(r1.clone());
    assert!(ok, "same value, other rev");
    assert_eq!(hist(&v, id).len(), n, "the same value was recorded");
    set(&mut v, id, fid, "p0", T0 + 4_000);
    let r4 = rev_of(&v, id, fid).unwrap();
    assert!(r4 != r0 && r4 != r1, "a value set again reused a rev");
    let uid = v.get(id).unwrap().field("username").unwrap().id;
    let (ru, n) = (rev_of(&v, id, uid).unwrap(), hist(&v, id).len());
    set(&mut v, id, uid, "u1", T0 + 5_000);
    let ok = rev_of(&v, id, uid).unwrap() != ru;
    assert!(ok, "text change kept the rev");
    assert_eq!(hist(&v, id).len(), n, "a text change was recorded");
}

/// Design §4: "A field new to the item gets a fresh `rev` and an empty `prior`"; "`update` takes
/// `rev` and `prior` from the item as it was before the call, never from the closure"; §7
/// imported history gets fresh ids. No id a caller carries in is kept.
#[test]
fn f5_07_insert_and_update_keep_no_id_the_caller_carries_in() {
    let mut v = v5();
    let (cf, ce, cp) = (Rev::random(), Rev::random(), Rev::random());
    let mut it = Item::new("carried", v.device_id(), T0);
    let mut f = Field::new("password", FieldKind::Password, pw("c0"), T0);
    let fid = f.id;
    (f.rev, f.prior) = (Some(cf.clone()), vec![(cp.clone(), T0 - 1)]);
    let mut e = HistoryEntry::new(pw("old"), T0 - 5, Some(fid));
    e.rev = Some(ce.clone());
    (it.fields, it.history) = (vec![f], vec![e]);
    let id = v.try_insert(it, T0).unwrap();
    let got = v.get(id).unwrap().field_by_id(fid).unwrap().clone();
    let ok = got.rev.is_some() && got.rev != Some(cf.clone());
    assert!(ok, "field rev kept");
    assert!(got.prior.is_empty(), "carried prior kept");
    let e = entry(&v, id, "old").rev;
    assert!(e.is_some() && e != Some(ce), "carried entry id kept");
    edit(&mut v, id, T0 + 1_000, |i| {
        let f = &mut i.fields[0];
        (f.rev, f.prior, f.name) = (Some(cf), vec![(cp, T0)], "renamed".into());
    });
    let after = v.get(id).unwrap().field_by_id(fid).unwrap().clone();
    let ok = after.rev == got.rev && after.prior.is_empty();
    assert!(ok, "update took closure ids");
}

/// 02 `Item::is_current_value`: true when "the entry names the field and carries both the field's
/// value id and its value"; design §9.2 (both, so a planted entry is not protected).
#[test]
fn f5_08_is_current_value_needs_the_field_its_rev_and_its_value() {
    let (mut v, id, fid) = base(v5());
    set(&mut v, id, fid, "p1", T0 + 1_000);
    let it = v.get(id).unwrap();
    let r = it.field_by_id(fid).unwrap().rev.clone();
    let uid = it.field("username").unwrap().id;
    let mk = |val: &str, rev: Option<Rev>, field: Option<Uuid>| {
        let mut e = HistoryEntry::new(pw(val), T0, field);
        e.rev = rev;
        e
    };
    let cases = [
        ("rev, value and field", mk("p1", r.clone(), Some(fid)), true),
        ("other value", mk("p9", r.clone(), Some(fid)), false),
        ("other rev", mk("p1", Some(Rev::random()), Some(fid)), false),
        ("no field id", mk("p1", r.clone(), None), false),
        ("another field", mk("p1", r.clone(), Some(uid)), false),
        ("unknown field", mk("p1", r, Some(Uuid::new_v4())), false),
        ("past entry", entry(&v, id, "p0"), false),
    ];
    for (n, e, want) in cases {
        assert_eq!(it.is_current_value(&e), want, "{n}");
    }
}

/// 2026-12-23 (removal of formats 1 to 4, package 4g): f5_09 on a vault created at 5 (the upgrade
/// half goes with formats 1 to 4). Design §3 "A `rev` is never printed, logged, exported or
/// shown"; 02 "`export_csv` know[s] no id". Two value changes and one history deletion give
/// value ids, `prior` pairs and a marker; the CSV export holds none of them in any spelling.
#[test]
fn f5_09_export_holds_no_id_at_5() {
    let (mut v, id, fid) = base(v5());
    set(&mut v, id, fid, "p1", T0 + 1_000);
    set(&mut v, id, fid, "p2", T0 + 2_000);
    del(&mut v, id, "p0", T0 + 3_000);
    let (found, missing) = ids_in_file(&v.serialize(), P);
    assert!(
        found.len() >= 5 && missing == 0,
        "setup: ids, prior pairs and a marker"
    );
    let ok = !shows_an_id(&export_csv(&v).0, &found);
    assert!(ok, "the export shows an id");
}

/// 02 "Imported items get fresh ids"; design §7 "imported fields and history get fresh ids". A
/// CSV imported twice shares no value id; a 1PUX item's carried history gets one id per entry,
/// so each entry is deleted alone, also two at one stamp.
#[test]
fn f5_10_imports_start_new_lineages() {
    let mut v = v5();
    let csv = b"title,username,password,url,notes,totp\nA,alice,pa,,,\nB,bob,pb,,,\n";
    for _ in 0..2 {
        for it in import_csv(csv, &CsvMapping::default(), v.device_id(), T0).unwrap() {
            v.try_insert(it, T0).unwrap();
        }
    }
    let revs: Vec<Rev> = v
        .items()
        .flat_map(|i| i.fields.iter().map(|f| f.rev.clone().unwrap()))
        .collect();
    assert_eq!(revs.len(), 8);
    for (k, r) in revs.iter().enumerate() {
        let ok = !revs[k + 1..].contains(r);
        assert!(ok, "two imported fields share an id");
    }
    let h = r#"[{"value":"h1","time":1600000000},{"value":"h2","time":1600000000},{"value":"h3","time":1600000100}]"#;
    let det = format!(
        r#"{{"loginFields":[{{"value":"cur","name":"password","designation":"password","fieldType":"P"}}],"notesPlain":"","sections":[],"passwordHistory":{h}}}"#
    );
    let it = import_1pux(&pux(&det), v.device_id(), T0)
        .unwrap()
        .remove(0);
    let id = v.try_insert(it, T0).unwrap();
    assert_eq!(hist(&v, id).len(), 3, "setup: three carried entries");
    for (k, val) in ["h1", "h2", "h3"].iter().enumerate() {
        del(&mut v, id, val, T0 + 10);
        assert_eq!(hist(&v, id).len(), 2 - k, "deleting {val} removed another");
    }
}
fn pux(details: &str) -> Vec<u8> {
    use std::io::Write;
    let item = format!(
        r#"{{"uuid":"u1","createdAt":1600000000,"updatedAt":1700000000,"state":"active","categoryUuid":"001","details":{details},"overview":{{"title":"hist","url":""}}}}"#
    );
    let data = format!(r#"{{"accounts":[{{"vaults":[{{"items":[{item}]}}]}}]}}"#);
    let mut buf = std::io::Cursor::new(Vec::new());
    let mut z = zip::ZipWriter::new(&mut buf);
    let opt = zip::write::SimpleFileOptions::default();
    z.start_file("export.data", opt).unwrap();
    z.write_all(data.as_bytes()).unwrap();
    z.finish().unwrap();
    buf.into_inner()
}

// ---------------------------------------------------------------------------------------------
// History at 5 (design §4 "History merge", "Deletion"; §6)
// ---------------------------------------------------------------------------------------------

/// Two passwords changed in one write share a stamp. 02 `remove_history_entry_by_rev` deletes
/// "the history entry .. whose id is `rev`": exactly one; the stamp call at 5 deletes "every entry
/// at `replaced_at`".
#[test]
fn f5_11_delete_by_rev_removes_one_of_two_entries_at_one_stamp() {
    let mut v = v5();
    let mut it = Item::new("two", v.device_id(), T0);
    let fa = Field::new("pin", FieldKind::Password, pw("a0"), T0);
    let fb = Field::new("password", FieldKind::Password, pw("b0"), T0);
    it.fields.extend([fa, fb]);
    let id = v.insert(it, T0);
    edit(&mut v, id, T0 + 1_000, |i| {
        i.fields[0].value = pw("a1");
        i.fields[1].value = pw("b1");
    });
    let at = entry(&v, id, "a0").replaced_at;
    assert_eq!(at, entry(&v, id, "b0").replaced_at, "setup: one stamp");
    let mut w = fresh(&v);
    del(&mut w, id, "a0", T0 + 2_000);
    let ok = hist(&fresh(&w), id) == ["b0"];
    assert!(ok, "not exactly one entry removed");
    let mut s = fresh(&v);
    s.remove_history_entry(id, at, T0 + 2_000).unwrap();
    assert!(hist(&s, id).is_empty(), "the stamp call left an entry");
}

/// A current-value entry: A changes p0 to p1 (entry p0 under the old rev); B renames the field
/// later; B's field wins holding p0 under that rev (design §4 "Deletion": "a rename-wins merge can
/// leave [it] in the history"). The by-rev call refuses it, the stamp call refuses it when nothing
/// else is at that stamp, an unknown id is refused, nothing changes; `clear_history` leaves it.
#[test]
fn f5_12_the_current_value_cannot_be_deleted() {
    let (s, id, fid) = base(v5());
    let (mut a, mut b) = (copy_as(&s, dev(0xa1)), copy_as(&s, dev(0xb1)));
    set(&mut a, id, fid, "p1", T0 + 1_000);
    rename(&mut b, id, fid, T0 + 2_000);
    let m = orders(&a, &b);
    assert!(agree(&m), "merge orders differ");
    let mut m = fresh(&m[0].1);
    assert_eq!(value(&m, id, fid), "p0", "setup: the rename wins");
    let cur = entry(&m, id, "p0");
    let ok = m.get(id).unwrap().is_current_value(&cur);
    assert!(ok, "setup: p0 current");
    assert!(has(&m, id, "p1"), "the concurrent loser p1 is not recorded");
    let (snap, len) = (snap_vault(&m), m.serialized_len());
    let r = cur.rev.clone().unwrap();
    let ok = malformed(m.remove_history_entry_by_rev(id, &r, T0 + 3_000));
    assert!(ok, "by rev");
    let by_stamp = m.remove_history_entry(id, cur.replaced_at, T0 + 3_000);
    let alone = entry(&m, id, "p1").replaced_at != cur.replaced_at;
    assert!(!alone || malformed(by_stamp), "by stamp");
    let unknown = m.remove_history_entry_by_rev(id, &Rev::random(), T0 + 3_000);
    assert!(malformed(unknown), "unknown id accepted");
    let ok = snap_vault(&m) == snap && m.serialized_len() == len;
    assert!(ok, "a refusal changed it");
    m.clear_history(id, T0 + 4_000).unwrap();
    let ok = hist(&m, id) == ["p0"];
    assert!(ok, "clear_history: only the current value stays");
}

/// Design §4 "Deletion": markers are unioned, so a deletion survives a merge with a device that
/// still holds the record, in both directions and in a second round.
#[test]
fn f5_13_a_deletion_survives_merges_in_both_directions() {
    let (mut a, id, fid) = base(v5());
    set(&mut a, id, fid, "p1", T0 + 1_000);
    set(&mut a, id, fid, "p2", T0 + 2_000);
    let b = copy_as(&a, dev(0xb2));
    del(&mut a, id, "p1", T0 + 3_000);
    let m = orders(&a, &b);
    let m2 = orders(&m[0].1, &m[1].1);
    assert!(agree(&m) && agree(&m2), "merge orders differ");
    for (n, v) in m.iter().chain(m2.iter()) {
        assert!(!has(v, id, "p1"), "{n}: the deleted entry is back");
        assert!(has(v, id, "p0") && value(v, id, fid) == "p2", "{n}");
    }
}

/// hc7_16 at 5: three devices, every order, three rounds: a deletion made on A never returns from
/// B or C, and the three converge (design §4 "Deletion"; §5 convergence).
#[test]
fn f5_14_a_deletion_survives_three_devices() {
    let (mut a, id, fid) = base(v5());
    for (k, x) in ["p1", "p2", "p3"].iter().enumerate() {
        set(&mut a, id, fid, x, T0 + 1_000 * (k as u64 + 1));
    }
    let (mut b, c) = (copy_as(&a, dev(0xb5)), copy_as(&a, dev(0xc5)));
    del(&mut a, id, "p1", T0 + 5_000);
    edit(&mut b, id, T0 + 6_000, |i| i.title = "B title".into());
    let mut d = [a, b, c];
    for round in 0..3 {
        for (x, y) in [(0, 1), (1, 2), (2, 0), (1, 0), (2, 1), (0, 2)] {
            let src = fresh(&d[y]);
            d[x].merge_from(&src).unwrap();
        }
        let ok = d.iter().all(|v| !has(v, id, "p1"));
        assert!(ok, "round {round}: p1 is back");
    }
    assert!(same(&d[0], &d[1]) && same(&d[1], &d[2]), "not converged");
    assert_eq!(d[2].get(id).unwrap().title, "B title");
}

/// Design §4 "History merge": "per field, the ten greatest .. stay" (owner decision 2026-12-12: ten
/// per field, not per item).
#[test]
fn f5_17_history_keeps_ten_per_field() {
    let mut v = v5();
    let mut it = Item::new("ten", v.device_id(), T0);
    let fx = Field::new("x", FieldKind::Password, pw("x0"), T0);
    let fy = Field::new("y", FieldKind::Pin, pw("y0"), T0);
    let (ix, iy) = (fx.id, fy.id);
    it.fields.extend([fx, fy]);
    let id = v.insert(it, T0);
    for k in 1..=15u64 {
        set(&mut v, id, ix, &format!("x{k}"), T0 + k * 10);
    }
    for k in 1..=3u64 {
        set(&mut v, id, iy, &format!("y{k}"), T0 + 1_000 + k);
    }
    let v = fresh(&v);
    let h = &v.get(id).unwrap().history;
    let of = |f: Uuid| h.iter().filter(|e| e.field_id == Some(f)).count();
    assert_eq!((of(ix), of(iy)), (10, 3), "entries per field");
    let ok = has(&v, id, "x14") && has(&v, id, "x5") && !has(&v, id, "x4");
    assert!(ok, "not the newest ten");
}

/// Design §4 "Writes": a value set again after its record was deleted is a new value (a fresh
/// `rev` no marker names), so replacing it records it again; the deleted record stays deleted.
#[test]
fn f5_18_a_deleted_value_set_again_is_recorded_again() {
    let (mut v, id, fid) = base(v5());
    set(&mut v, id, fid, "p1", T0 + 1_000);
    let old = entry(&v, id, "p0").rev;
    del(&mut v, id, "p0", T0 + 2_000);
    set(&mut v, id, fid, "p0", T0 + 3_000);
    set(&mut v, id, fid, "p2", T0 + 4_000);
    let v = fresh(&v);
    let ok = entry(&v, id, "p0").rev != old;
    assert!(ok, "recorded under the deleted id");
    assert_eq!(hist(&v, id).iter().filter(|x| *x == "p0").count(), 1);
}

// ---------------------------------------------------------------------------------------------
// hc7_11 to hc7_22 at 5 (03 §5 "Conflict losers and deleted history" for format 4; design §4
// "Ancestor or loser" for 5); no tie winner asserted
// ---------------------------------------------------------------------------------------------

/// Two copies of `s` under fixed device ids.
fn pair(s: &V, tag: u8) -> (V, V) {
    (copy_as(s, dev(0xa0 | tag)), copy_as(s, dev(0xb0 | tag)))
}

/// hc7_11 at 5: A sets p1 and deletes the entry p0; B renames the field later. B's field wins; A's
/// p1 is a concurrent loser (not in B's `prior`) and is kept in both orders.
#[test]
fn f5_19_loser_recorded_past_a_deleted_entry_after_a_rename() {
    let (s, id, fid) = base(v5());
    let (mut a, mut b) = pair(&s, 1);
    set(&mut a, id, fid, "p1", T0 + 1_000);
    del(&mut a, id, "p0", T0 + 1_001);
    rename(&mut b, id, fid, T0 + 2_000);
    let m = orders(&a, &b);
    assert!(agree(&m), "merge orders differ");
    assert!(m.iter().all(|(_, v)| kept(v, id, fid, "p1")), "p1 lost");
}

/// hc7_12 (B1) at 5: B took A's p1, set p2 and deleted the entry p1; A, still on p1, is an
/// ancestor (its rev is in B's `prior`) and brings nothing back.
#[test]
fn f5_20_b1_deleted_value_does_not_return_from_a_stale_device() {
    let (s, id, fid) = base(v5());
    let mut a = copy_as(&s, dev(0xa2));
    set(&mut a, id, fid, "p1", T0 + 1_000);
    let mut b = copy_as(&a, dev(0xb2));
    set(&mut b, id, fid, "p2", T0 + 2_000);
    del(&mut b, id, "p1", T0 + 2_001);
    let m = orders(&a, &b);
    assert!(agree(&m), "merge orders differ");
    for (n, v) in &m {
        assert!(!has(v, id, "p1"), "{n}: deleted p1 returned");
        assert!(value(v, id, fid) == "p2" && has(v, id, "p0"), "{n}");
    }
}

/// hc7_13 (B2) at 5: A sets p1 and deletes the entry p0; B never touched the item. p0 stays
/// deleted.
#[test]
fn f5_21_b2_deleted_value_does_not_return_from_an_untouched_copy() {
    let (s, id, fid) = base(v5());
    let (mut a, b) = pair(&s, 3);
    set(&mut a, id, fid, "p1", T0 + 1_000);
    del(&mut a, id, "p0", T0 + 1_001);
    let m = orders(&a, &b);
    assert!(agree(&m), "merge orders differ");
    for (n, v) in &m {
        assert!(!has(v, id, "p0") && value(v, id, fid) == "p1", "{n}");
    }
}

/// hc7_14 (B3) at 5: deleting the old entry after every change; B, synced after the first change,
/// brings back neither p0 nor p1.
#[test]
fn f5_22_b3_delete_after_every_change() {
    let (s, id, fid) = base(v5());
    let (mut a, b) = pair(&s, 4);
    set(&mut a, id, fid, "p1", T0 + 1_000);
    del(&mut a, id, "p0", T0 + 1_001);
    let b = merged(&b, &a);
    set(&mut a, id, fid, "p2", T0 + 2_000);
    del(&mut a, id, "p1", T0 + 2_001);
    let ok = hist(&b, id).is_empty() && value(&b, id, fid) == "p1";
    assert!(ok, "setup");
    for (n, v) in &orders(&a, &b) {
        assert!(hist(v, id).is_empty(), "{n}: a deleted value returned");
        assert_eq!(value(v, id, fid), "p2", "{n}");
    }
}

/// hc7_15 at 5: "the rule errs toward keeping a value". A and B change the password from the base;
/// B deletes its own record of p0. A's p1 is a concurrent loser and is kept.
#[test]
fn f5_23_genuine_loser_kept_despite_the_kept_sides_marker() {
    let (s, id, fid) = base(v5());
    let (mut a, mut b) = pair(&s, 5);
    set(&mut a, id, fid, "p1", T0 + 1_000);
    set(&mut b, id, fid, "p2", T0 + 2_000);
    del(&mut b, id, "p0", T0 + 2_001);
    let m = orders(&a, &b);
    assert!(agree(&m), "merge orders differ");
    for (n, v) in &m {
        let ok = has(v, id, "p1") && value(v, id, fid) == "p2";
        assert!(ok, "{n}: p1 lost");
    }
}

/// All ordered pairs merged `rounds` times; then whether one more round changes nothing and every
/// device is equal.
fn converge(d: &mut [V], rounds: usize) -> bool {
    let pairs: Vec<(usize, usize)> = (0..d.len())
        .flat_map(|x| (0..d.len()).map(move |y| (x, y)))
        .filter(|(x, y)| x != y)
        .collect();
    for _ in 0..rounds {
        for &(x, y) in &pairs {
            let src = fresh(&d[y]);
            d[x].merge_from(&src).unwrap();
        }
    }
    let mut quiet = true;
    for &(x, y) in &pairs {
        let src = fresh(&d[y]);
        quiet &= !d[x].merge_from(&src).unwrap().changed();
    }
    quiet && d.windows(2).all(|w| same(&w[0], &w[1]))
}
fn three(s: &V, tag: u8) -> Vec<V> {
    (0..3u8).map(|k| copy_as(s, dev(tag + k))).collect()
}
fn rng(seed: u64) -> rand::rngs::StdRng {
    rand::rngs::StdRng::seed_from_u64(seed)
}

/// hc7_17 at 5 (design §5 "no value lost unless ten other entries of its field rank above it"):
/// random scripts on three devices (values from a set of five, renames, random merges, clocks that
/// coincide), no deletion. After convergence every value written is current or recorded, unless
/// the field's history is full; the devices end equal and quiet.
#[test]
fn f5_24_no_value_lost_without_deletions_three_devices() {
    let (mut bad, mut full_runs, mut entries) = (vec![], 0, 0);
    for seed in 0..200u64 {
        let mut rng = rng(0x1222_0000 + seed);
        let (s, id, fid) = base(v5());
        let mut d = three(&s, 0x20);
        let mut clocks = [T0 + 10; 3];
        let mut written = vec!["p0".to_string()];
        for _ in 0..14 {
            let x = rng.gen_range(0..3);
            clocks[x] += rng.gen_range(0..3u64) * 1_000;
            match rng.gen_range(0..4) {
                0 | 1 => {
                    written.push(format!("p{}", rng.gen_range(1..=5)));
                    set(&mut d[x], id, fid, written.last().unwrap(), clocks[x]);
                }
                2 => rename(&mut d[x], id, fid, clocks[x]),
                _ => {
                    let src = fresh(&d[(x + rng.gen_range(1..3)) % 3]);
                    d[x].merge_from(&src).unwrap();
                }
            }
        }
        if !converge(&mut d, 4) {
            bad.push(format!("seed {seed}: not converged or not quiet"));
        }
        let n = hist(&d[0], id).len();
        (full_runs, entries) = (full_runs + usize::from(n >= 10), entries + n);
        if n < 10 && !written.iter().all(|w| kept(&d[0], id, fid, w)) {
            bad.push(format!("seed {seed}: a written value was lost"));
        }
    }
    eprintln!("INFO f5_24: {entries} entries kept, {full_runs} runs with a full history");
    assert!(full_runs < 60, "the limit exempts too many runs");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// hc7_18 at 5 (design §5 "a deleted entry never returns, under any rev"; "no value lost unless ..
/// a user deleted it"): three devices, one clock that only moves forward, a new value on every
/// write, deletions of past entries by id, random merges. After convergence no deleted value is
/// recorded, every other value is current or recorded (unless the field is full), and the devices
/// end equal and quiet.
#[test]
fn f5_25_deletions_never_return_three_devices() {
    let (mut bad, mut dels, mut held) = (vec![], 0, 0);
    for seed in 0..200u64 {
        let mut rng = rng(0x1222_1000 + seed);
        let (s, id, fid) = base(v5());
        let mut d = three(&s, 0x30);
        let (mut written, mut deleted) = (vec!["p0".to_string()], vec![]);
        for step in 0..16u64 {
            let (x, at) = (rng.gen_range(0..3), T0 + 1_000 * (step + 1));
            match rng.gen_range(0..4) {
                0 | 1 => {
                    written.push(format!("v{step}"));
                    set(&mut d[x], id, fid, written.last().unwrap(), at);
                }
                2 => {
                    let it = d[x].get(id).unwrap().clone();
                    let past: Vec<_> = it
                        .history
                        .iter()
                        .filter(|h| !it.is_current_value(h))
                        .collect();
                    if !past.is_empty() {
                        let e = past[rng.gen_range(0..past.len())].value.expose_secret();
                        del(&mut d[x], id, e, at);
                        deleted.push(e.to_string());
                    }
                }
                _ => {
                    let src = fresh(&d[(x + rng.gen_range(1..3)) % 3]);
                    d[x].merge_from(&src).unwrap();
                }
            }
        }
        // deletions that still had to travel: another device held the value before
        held += deleted
            .iter()
            .filter(|w| d.iter().any(|v| has(v, id, w)))
            .count();
        dels += deleted.len();
        if !converge(&mut d, 4) {
            bad.push(format!("seed {seed}: not converged or not quiet"));
        }
        let full = hist(&d[0], id).len() >= 10;
        if deleted.iter().any(|w| has(&d[0], id, w)) {
            bad.push(format!("seed {seed}: a deleted value returned"));
        }
        let lost = written
            .iter()
            .any(|w| !deleted.contains(w) && !kept(&d[0], id, fid, w));
        if lost && !full {
            bad.push(format!("seed {seed}: a value nobody deleted was lost"));
        }
    }
    eprintln!("INFO f5_25: {dels} deletions, {held} still held elsewhere before convergence");
    assert!(dels > 60 && held > 10, "the scripts delete too little");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// hc7_20 at 5: 02 `serialized_len_with` gives "the same refusal" as `try_insert` for an id the
/// vault holds, with nothing mutated, and the exact length for new items.
#[test]
fn f5_26_serialized_len_with_matches_try_insert_at_5() {
    let (v, id, _) = base(v5());
    let held = v.get(id).unwrap().clone();
    let before = snap_vault(&v);
    let pe = v.serialized_len_with(std::slice::from_ref(&held), T0 + 10);
    let mut w = fresh(&v);
    let te = w.try_insert(held, T0 + 10);
    let same_text = match (&pe, &te) {
        (Err(VaultError::Malformed(a)), Err(VaultError::Malformed(b))) => a == b,
        _ => false,
    };
    assert!(same_text, "len_with and try_insert disagree");
    let ok = snap_vault(&v) == before && snap_vault(&w) == before;
    assert!(ok, "a refusal mutated");
    let mut it = Item::new("new", v.device_id(), T0);
    it.fields
        .push(Field::new("password", FieldKind::Password, pw("n"), T0));
    it.history.push(HistoryEntry::new(pw("o"), T0 - 1, None));
    let n = v
        .serialized_len_with(std::slice::from_ref(&it), T0 + 20)
        .unwrap();
    w.try_insert(it, T0 + 20).unwrap();
    assert_eq!(n, w.serialize().len(), "predicted length at 5");
}

/// hc7_21 at 5 (design §5: "commutativity with byte equality; idempotence with no tie exemption;
/// convergence"): three devices over every item operation (value, title, field added and removed,
/// delete, recover, permanent delete, history deletion by id), random merges, coinciding clocks.
/// At every merge both orders of the pair are equal and merging the same input again changes
/// nothing; at the end the devices converge and are quiet.
#[test]
fn f5_27_merge_laws_three_devices_all_operations() {
    let (mut bad, mut differ, mut tomb) = (vec![], 0, 0);
    for seed in 0..150u64 {
        let mut rng = rng(0x1222_2000 + seed);
        let (s, id, fid) = base(v5());
        let mut d = three(&s, 0x40);
        let mut clocks = [T0 + 10; 3];
        for step in 0..18u64 {
            let x = rng.gen_range(0..3);
            clocks[x] += rng.gen_range(0..2u64) * 1_000;
            let (now, k) = (clocks[x], rng.gen_range(0..4));
            let v = &mut d[x];
            let _ = match rng.gen_range(0..9) {
                0 | 1 => v.set_field(id, fid, pw(&format!("p{k}")), now),
                2 => v.update(id, now, |i| i.title = format!("t{k}")),
                3 => v.update(id, now, |i| {
                    let f = Field::new(format!("f{step}"), FieldKind::Password, pw("x"), now);
                    i.fields.push(f)
                }),
                4 => v.update(id, now, |i| {
                    i.fields.retain(|f| f.id == fid || f.name == "username")
                }),
                5 => v.delete(id, now),
                6 => v.recover(id, now),
                7 => v.delete_permanently(id, now),
                _ => {
                    let it = v.get(id).unwrap().clone();
                    match it.history.iter().find(|h| !it.is_current_value(h)) {
                        Some(e) => v.remove_history_entry_by_rev(id, e.rev.as_ref().unwrap(), now),
                        None => Ok(()),
                    }
                }
            };
            if rng.gen_bool(0.5) {
                let y = (x + rng.gen_range(1..3)) % 3;
                let dead = |v: &V| v.get(id).unwrap().is_deleted();
                differ += usize::from(!same(&d[x], &d[y]));
                tomb += usize::from(dead(&d[x]) != dead(&d[y]));
                let [(_, xy), (_, yx)] = orders(&d[x], &d[y]);
                if !same(&xy, &yx) {
                    bad.push(format!(
                        "seed {seed} step {step}: a merge is not commutative"
                    ));
                }
                let mut again = fresh(&xy);
                if again.merge_from(&fresh(&d[y])).unwrap().changed() || !same(&again, &xy) {
                    bad.push(format!("seed {seed} step {step}: a repeated merge changed"));
                }
                d[x] = xy;
            }
        }
        if !converge(&mut d, 5) {
            bad.push(format!("seed {seed}: not converged or not quiet"));
        }
    }
    eprintln!("INFO f5_27: {differ} merges of differing copies, {tomb} with one side deleted");
    let ok = differ > 100 && tomb > 20;
    assert!(ok, "the scripts reach too few states");
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// Merge at 5 (design §4 "Field merge", "Restamp", "Attributes, item winner, tombstones")
// ---------------------------------------------------------------------------------------------

/// m03 at 5 (03 §9 "A edits username, B edits password ... both converge"): different fields both
/// survive; on one field the greater stamp wins in both orders and the other is recorded; at one
/// stamp the orders agree whichever value wins (design §4 "the greater `rev` wins"), and the other
/// password is recorded. Ties on the title too.
#[test]
fn f5_28_field_level_merge_and_ties_agree_in_both_orders() {
    let (s, id, fid) = base(v5());
    let uid = s.get(id).unwrap().field("username").unwrap().id;
    let (mut a, mut b) = pair(&s, 7);
    set(&mut a, id, uid, "from-a", T0 + 200);
    set(&mut b, id, fid, "from-b", T0 + 210);
    let m = orders(&a, &b);
    assert!(agree(&m), "different fields: orders differ");
    assert!(value(&m[0].1, id, uid) == "from-a" && value(&m[0].1, id, fid) == "from-b");
    let (mut a, mut b) = pair(&s, 8);
    set(&mut a, id, fid, "newer", T0 + 400);
    set(&mut b, id, fid, "older", T0 + 300);
    let m = orders(&a, &b);
    let ok = agree(&m) && value(&m[0].1, id, fid) == "newer";
    assert!(ok, "the greater stamp");
    let ok = has(&m[0].1, id, "older");
    assert!(ok, "the concurrent loser is recorded");
    for k in 0..8u8 {
        let (mut a, mut b) = (copy_as(&s, dev(0x50 + k)), copy_as(&s, dev(0x60 + k)));
        set(&mut a, id, fid, "A", T0 + 500);
        set(&mut b, id, fid, "B", T0 + 500);
        edit(&mut a, id, T0 + 500, |i| i.title = "TA".into());
        edit(&mut b, id, T0 + 500, |i| i.title = "TB".into());
        let m = orders(&a, &b);
        assert!(agree(&m), "tie {k}: the two orders differ");
        let (w, t) = (
            value(&m[0].1, id, fid),
            m[0].1.get(id).unwrap().title.clone(),
        );
        assert!(["A", "B"].contains(&w.as_str()) && ["TA", "TB"].contains(&t.as_str()));
        let loser = if w == "A" { "B" } else { "A" };
        assert!(has(&m[0].1, id, loser), "tie {k}: loser not recorded");
    }
}

/// m05 at 5: fifteen changes keep the ten newest; a text change records nothing; two devices
/// diverging keep the losing password; a deletion by id survives the next exchange.
#[test]
fn f5_29_history_union_and_deletion_across_two_devices() {
    let (s, id, fid) = base(v5());
    let mut a = copy_as(&s, dev(0xa9));
    for k in 0..15u64 {
        set(&mut a, id, fid, &format!("p{}", k + 1), T0 + 1_000 + k);
    }
    assert_eq!(hist(&a, id).len(), 10);
    let ok = has(&a, id, "p14") && !has(&a, id, "p4");
    assert!(ok, "not the newest ten");
    a.set_field_named(id, "username", pw("x"), T0 + 2_000)
        .unwrap();
    assert_eq!(hist(&a, id).len(), 10, "a text change was recorded");
    let mut b = copy_as(&a, dev(0xb9));
    set(&mut b, id, fid, "b-pass", T0 + 3_000);
    set(&mut a, id, fid, "a-pass", T0 + 3_001);
    let [(_, mut ab), (_, ba)] = orders(&a, &b);
    let ok = same(&ab, &ba) && has(&ab, id, "b-pass");
    assert!(ok, "the losing password");
    del(&mut ab, id, "b-pass", T0 + 4_000);
    let m = orders(&ab, &ba);
    assert!(agree(&m) && !has(&m[0].1, id, "b-pass"), "the deletion");
}

/// Design §5 "idempotence with no tie exemption": merging the same file again changes nothing,
/// ties included; a vault merged with a copy of itself changes nothing.
#[test]
fn f5_30_merging_the_same_input_again_changes_nothing() {
    let (s, id, fid) = base(v5());
    let (mut a, mut b) = pair(&s, 10);
    set(&mut a, id, fid, "A", T0 + 500);
    set(&mut b, id, fid, "B", T0 + 500);
    edit(&mut b, id, T0 + 500, |i| i.favorite = true);
    let mut ab = merged(&a, &b);
    let snap = fresh(&ab);
    for src in [fresh(&b), fresh(&ab)] {
        let r = ab.merge_from(&src).unwrap();
        let ok = !r.changed() && same(&ab, &snap);
        assert!(ok, "a repeated input changed it");
    }
    let mut ba = merged(&b, &a);
    let r = ba.merge_from(&fresh(&a)).unwrap();
    assert!(!r.changed() && same(&ba, &snap));
}

/// Owner decision 2026-12-18 (second merge review): two tombstones merge to the later `deleted_at`,
/// in both orders, also when the other tombstone carries the later `modified_at`.
#[test]
fn f5_31_two_tombstones_merge_to_the_later_deletion() {
    let (s, id, _) = base(v5());
    let (mut a, mut b) = pair(&s, 11);
    a.delete(id, T0 + 3_000).unwrap();
    b.delete(id, T0 + 1_000).unwrap();
    let when = |v: &V| v.get(id).unwrap().deleted_at;
    let ok = orders(&a, &b)
        .iter()
        .all(|(_, v)| when(v) == Some(T0 + 3_000));
    assert!(ok, "plain");
    edit(&mut b, id, T0 + 5_000, |i| {
        i.title = "edited in the trash".into()
    });
    let ok = b.get(id).unwrap().modified_at > a.get(id).unwrap().modified_at;
    assert!(ok, "setup");
    let m = orders(&a, &b);
    assert!(agree(&m), "orders differ");
    let ok = m.iter().all(|(_, v)| when(v) == Some(T0 + 3_000));
    assert!(ok, "not the later deletion");
}

/// Package 3 merge review fix W1 (as built; at 5 only, recorded for the 03 §5 text): an
/// attachment reference both sides hold resolves to the item winner's copy, in both orders.
#[test]
fn f5_32_attachments_follow_the_item_winner() {
    let (mut s, id, _) = base(v5());
    let r = attachment::new_ref("one.txt", 3, T0).unwrap();
    let aid = r.id;
    s.add_attachment_ref(id, r, T0 + 10).unwrap();
    for (a_at, want) in [(1_000, "one.txt"), (3_000, "a.txt")] {
        let (mut a, mut b) = pair(&s, 12);
        edit(&mut a, id, T0 + a_at, |i| {
            i.attachments[0].name = "a.txt".into()
        });
        edit(&mut b, id, T0 + 2_000, |i| i.title = "B".into());
        for (n, v) in &orders(&a, &b) {
            let got = v.get(id).unwrap().attachment(aid).map(|r| r.name.clone());
            assert_eq!(got.as_deref(), Some(want), "{n}: not the winner's copy");
        }
    }
}

/// 02 `try_insert`: "in a vault at format 5 an id the vault already holds, live, in the trash or as
/// a stripped shell, is REFUSED with `Malformed(..already in the vault..)` and nothing changes";
/// below 5 the same call replaces (`f5_02`).
#[test]
fn f5_33_insert_over_a_held_id_is_refused_at_5() {
    let (mut v, live, _) = base(v5());
    let (trash, shell) = (login(&mut v).0, login(&mut v).0);
    v.delete(trash, T0 + 10).unwrap();
    v.delete(shell, T0 + 10).unwrap();
    v.delete_permanently(shell, T0 + 20).unwrap();
    for (n, id) in [("live", live), ("trash", trash), ("stripped shell", shell)] {
        let mut it = v.get(id).unwrap().clone();
        it.title = "replacement".into();
        let (snap, len) = (snap_vault(&v), v.serialized_len());
        let r = v.try_insert(it, T0 + 100);
        let text =
            matches!(&r, Err(VaultError::Malformed(m)) if m.contains("already in the vault"));
        assert!(text, "{n}: not refused");
        let ok = snap_vault(&v) == snap && v.serialized_len() == len;
        assert!(ok, "{n}: changed");
    }
}

// ---------------------------------------------------------------------------------------------
// Restore at 5 (design §4 "Restore"; 03 §4)
// ---------------------------------------------------------------------------------------------

/// Design §4 "Restore": a restored field whose value differs gets a fresh `rev`, its `prior` holds
/// the current rev, and the value it replaces is recorded as the newest entry
/// (`replaced_at ≤ item.modified_at`).
#[test]
fn f5_36_restore_at_5_records_the_replaced_value_under_a_fresh_rev() {
    let (mut v, id, fid) = base(v5());
    let (backup, r0) = (fresh(&v), rev_of(&v, id, fid));
    set(&mut v, id, fid, "p1", T0 + 1_000);
    set(&mut v, id, fid, "p2", T0 + 2_000);
    let r2 = rev_of(&v, id, fid).unwrap();
    v.restore_content_from(&backup, RestoreSource::SameKey, T0 + 5_000)
        .unwrap();
    let it = v.get(id).unwrap();
    let f = it.field_by_id(fid).unwrap();
    assert_eq!(value(&v, id, fid), "p0");
    let ok = f.rev.is_some() && f.rev != r0 && f.rev != Some(r2.clone());
    assert!(ok, "not fresh");
    let ok = f.prior.iter().any(|(r, _)| *r == r2);
    assert!(ok, "the replaced rev is not in prior");
    let newest = it.history.iter().map(|h| h.replaced_at).max();
    let ok = Some(entry(&v, id, "p2").replaced_at) == newest;
    assert!(ok, "not the newest");
    assert!(it.history.iter().all(|h| h.replaced_at <= it.modified_at));
}

fn bin(pkg: &Path) -> PathBuf {
    pkg.join("vault.bin")
}

// ---------------------------------------------------------------------------------------------
// CLI (design §6 "by `vault upgrade` in the CLI"; §3 "never printed")
// ---------------------------------------------------------------------------------------------

/// Runs the `vault` binary (`cargo build -p vault-cli` first) on `pkg`; (exit code, stdout+stderr).
fn cli(pkg: &Path, password: &str, env: &[(&str, &str)], args: &[&str]) -> (i32, Vec<u8>) {
    let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/vault");
    let mut c = std::process::Command::new(exe);
    c.arg("--vault")
        .arg(pkg)
        .args(["--password-env", "QA_MPW"])
        .args(args);
    c.env("QA_MPW", password)
        .env("VAULT_BACKUPS_DIR", dev::backups_root(pkg));
    c.env("VAULT_DEV_KDF", "1")
        .env_remove("VAULT_FILE")
        .env_remove("VAULT_DEVICE_ID");
    c.envs(env.iter().copied());
    let out = c.output().unwrap();
    let mut s = out.stdout;
    s.extend_from_slice(&out.stderr);
    (out.status.code().unwrap_or(-1), s)
}

/// The CLI on a vault at 5 (init, add, edit, import, list, get, export): the file stays at 5, a
/// changed password is recorded under an id, the import gets ids, and no output and no export
/// shows any value id the file holds (design §3).
#[test]
fn f5_46_cli_works_at_5_and_prints_no_id() {
    let d = tempdir();
    let (pkg, mpw) = (d.path().join("c.vault"), "tidy-Walrus-orbit-Velvet-42");
    let (csv, out) = (d.path().join("in.csv"), d.path().join("out.csv"));
    std::fs::write(
        &csv,
        "title,username,password,url,notes,totp\nImported,bob,s3,,,\n",
    )
    .unwrap();
    let mut outs = vec![];
    type Step<'a> = (&'a [(&'a str, &'a str)], &'a [&'a str]);
    let steps: [Step; 8] = [
        (&[], &["init", "--kdf-test-params"]),
        (
            &[("VAULT_ITEM_PASSWORD", "s1")],
            &["add", "--title", "Site", "--password-field"],
        ),
        (
            &[("NEWPW", "s2")],
            &["edit", "Site", "--set-env", "password=NEWPW"],
        ),
        (
            &[],
            &["import", "--format", "csv", "--in", csv.to_str().unwrap()],
        ),
        (&[], &["list"]),
        (&[], &["get", "Site", "--reveal", "--ids"]),
        (&[], &["get", "Imported", "--reveal"]),
        (&[], &["export", "--out", out.to_str().unwrap(), "--yes"]),
    ];
    for (env, args) in steps {
        let (rc, o) = cli(&pkg, mpw, env, args);
        assert_eq!(rc, 0, "vault {}", args[0]);
        outs.push(o);
    }
    let file = std::fs::read(bin(&pkg)).unwrap();
    assert_eq!(version_of(&file), 5);
    let v = open(&file, mpw).unwrap();
    assert!(titles(&v) == ["Imported", "Site"] && all_have_ids(&v));
    let site = v.items().find(|i| i.title == "Site").unwrap().id;
    assert!(entry(&v, site, "s1").rev.is_some(), "the replaced password");
    let (found, missing) = ids_in_file(&file, mpw);
    assert!(missing == 0 && found.len() >= 6, "setup: ids in the file");
    outs.push(std::fs::read(&out).unwrap());
    for (k, o) in outs.iter().enumerate() {
        assert!(!shows_an_id(o, &found), "output {k} shows a value id");
    }
}
