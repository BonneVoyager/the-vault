//! Format version 5 (2026-12-22, format 5 package 7b): checks of the format 5 rules written from
//! `docs/format-5-design.md` (revision 3, approved; §2 to §8), 01 §1, §7, §9, 02 (`upgrade_format`,
//! `try_insert`, `is_current_value`, `remove_history_entry_by_rev`, the merge refusal
//! `StaleKeyEpoch`, `restore_content_from`), 03 §4 restore, §5 "Key epoch", "Two passwords",
//! "Upgrade stamp", and the owner decisions recorded with them (two tombstones merge to the later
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
use std::sync::Arc;
use uuid::Uuid;
use vault_core::*;
use vault_sync::{BackupKind, NoopHooks, SyncError, SyncedVault};

const P: &str = "ledger 1222 format five";
const P2: &str = "ledger 1222 second password";
const T0: u64 = 1_700_000_000_000;
type V = UnlockedVault;

// ---------------------------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------------------------

fn v5() -> V {
    V::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4())
}
/// A vault at version 4 under `P` (the committed empty v4 file; a password change keeps 4).
fn v4() -> V {
    let mut v = v4_vault(Uuid::new_v4());
    let kdf = KdfParams::for_tests();
    v.change_password(&pw(FIXTURE_PW), &pw(P), kdf, 1).unwrap();
    assert_eq!(v.header().format_version, 4);
    v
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
fn add(v: &mut V, title: &str, at: u64) -> Uuid {
    let d = v.device_id();
    v.insert(Item::new(title, d, at), at)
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
/// The value ids alone (fields and entries), for two devices that derived them independently.
fn value_ids(v: &V) -> Vec<(FieldIds, Vec<Option<Rev>>)> {
    ids(v).into_iter().map(|((_, _, f, h), _)| (f, h)).collect()
}
fn same(a: &V, b: &V) -> bool {
    snap_vault(a) == snap_vault(b) && ids(a) == ids(b)
}
fn all_have_ids(v: &V) -> bool {
    v.items_including_deleted().all(|i| {
        i.fields.iter().all(|f| f.rev.is_some()) && i.history.iter().all(|h| h.rev.is_some())
    })
}
fn header_of(v: &V) -> (u16, u64, Option<u64>, [u8; 32]) {
    let h = v.header();
    (
        h.format_version,
        h.key_epoch,
        h.slots_modified_at,
        v.local_state_tag(),
    )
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
// Versions (01 §1, §9 "Version 5"; design §6 "Rules by version")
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

/// Design §6: only an explicit upgrade moves a file. A v4 file opens at 4; its writes, a plain
/// save and a merge of two v4 copies keep 4 and carry no id; 02 `is_current_value` "always false
/// below format 5"; `remove_history_entry_by_rev` is "unknown history entry" there; `try_insert`
/// "in a vault below 5 .. REPLACES that item as before".
#[test]
fn f5_02_a_v4_file_keeps_version_4_and_its_rules_until_upgraded() {
    let (mut u, id, fid) = base(open(&fixture("v4-basic.vault"), FIXTURE_PW).unwrap());
    set(&mut u, id, fid, "p1", T0 + 1_000);
    edit(&mut u, id, T0 + 2_000, |i| i.title = "renamed".into());
    let b = u.serialize();
    assert_eq!(version_of(&b), 4, "a plain save keeps 4");
    let mut w = open(&b, FIXTURE_PW).unwrap();
    let no_ids = w.items_including_deleted().all(|i| {
        let f = i
            .fields
            .iter()
            .all(|f| f.rev.is_none() && f.prior.is_empty());
        f && i.history.iter().all(|h| h.rev.is_none()) && i.removed_history_ids.is_empty()
    });
    assert!(no_ids, "an id written below 5");
    let it = w.get(id).unwrap();
    let probe = HistoryEntry::new(pw("p1"), T0, Some(fid));
    assert!(!it.is_current_value(&probe) && !it.history.iter().any(|h| it.is_current_value(h)));
    assert!(malformed(w.remove_history_entry_by_rev(
        id,
        &Rev::random(),
        T0 + 3_000
    )));
    let mut clone = w.get(id).unwrap().clone();
    clone.title = "replaced".into();
    w.try_insert(clone, T0 + 4_000)
        .expect("below 5 an insert replaces");
    assert_eq!(w.get(id).unwrap().title, "replaced");
    let mut peer = copy_as(&w, dev(0x42));
    edit(&mut peer, id, T0 + 5_000, |i| i.favorite = true);
    w.merge_from(&fresh(&peer)).unwrap();
    let ok = (w.header().format_version, version_of(&w.serialize())) == (4, 4);
    assert!(ok, "a v4 merge or save left version 4");
}

/// 02 `upgrade_format`: to 5, "ids of existing values are derived, nothing is restamped"; design
/// §6 "two Macs upgrading independently agree"; a second upgrade is a no-op; the saved file reads
/// back equal. A fixture and a built v4 vault with history.
#[test]
fn f5_03_upgrade_derives_ids_restamps_nothing_and_two_upgrades_agree() {
    let (mut h, id, fid) = base(v4());
    for (k, x) in ["p1", "p2", "p3"].iter().enumerate() {
        set(&mut h, id, fid, x, T0 + 1_000 * (k as u64 + 1));
    }
    let cases = [
        ("v4-basic", fixture("v4-basic.vault"), FIXTURE_PW),
        ("history", h.serialize(), P),
    ];
    for (n, bytes, p) in cases {
        let (mut a, mut b) = (open(&bytes, p).unwrap(), open(&bytes, p).unwrap());
        b.set_device_id(dev(0x0b));
        let before = snap_vault(&a);
        a.upgrade_format(&pw(p), u64::MAX / 4).unwrap();
        b.upgrade_format(&pw(p), T0).unwrap();
        assert_eq!(a.header().format_version, 5, "{n}");
        assert!(snap_vault(&a) == before, "{n}: content or a stamp changed");
        assert!(all_have_ids(&a), "{n}: a value without an id");
        assert!(value_ids(&a) == value_ids(&b), "{n}: two upgrades differ");
        let saved = a.serialize();
        assert_eq!(version_of(&saved), 5, "{n}");
        let r = open(&saved, p).unwrap();
        assert!(same(&r, &a), "{n}: the saved file reads back different");
        let h = header_of(&a);
        a.upgrade_format(&pw(p), u64::MAX / 2).unwrap();
        assert!(header_of(&a) == h && same(&a, &r), "{n}: second upgrade");
    }
}

/// Design §6 "Rules by version": "as soon as either side is format 5 the format 5 rules apply and
/// the result is format 5"; §5 "adoption by merge equals `upgrade_format`". A v4 copy merging its
/// upgraded twin ends equal to it, ids included; the twin, merging the v4 copy, changes nothing.
#[test]
fn f5_04_a_merge_with_a_copy_at_5_upgrades_and_equals_upgrade_format() {
    let (mut s, id, fid) = base(v4());
    set(&mut s, id, fid, "p1", T0 + 1_000);
    set(&mut s, id, fid, "p2", T0 + 2_000);
    let (mut a, mut b) = (copy_as(&s, dev(0xa4)), copy_as(&s, dev(0xb4)));
    b.upgrade_format(&pw(P), T0).unwrap();
    let b = fresh(&b);
    let r = a.merge_from(&fresh(&b)).unwrap();
    assert!(r.header_updated && a.header().format_version == 5);
    assert_eq!(version_of(&a.serialize()), 5);
    let ok = snap_vault(&a) == snap_vault(&b);
    assert!(ok, "content differs from the upgrade");
    assert!(value_ids(&a) == value_ids(&b), "adoption derived other ids");
    let mut b2 = fresh(&b);
    let r = b2.merge_from(&copy_as(&s, dev(0xc4))).unwrap();
    let ok = !r.changed() && same(&b2, &b);
    assert!(ok, "the twin changed on its v4 copy");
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

/// Design §3 "A `rev` is never printed, logged, exported or shown"; 02 "`export_csv` know[s] no
/// id". The export is the same before and after the upgrade and holds no id in any form.
#[test]
fn f5_09_export_holds_no_id_and_is_unchanged_by_the_upgrade() {
    let (mut v, id, fid) = base(v4());
    set(&mut v, id, fid, "p1", T0 + 1_000);
    let before = export_csv(&v).0.clone();
    v.upgrade_format(&pw(P), T0).unwrap();
    assert!(export_csv(&v).0 == before, "the upgrade changed the export");
    set(&mut v, id, fid, "p2", T0 + 2_000);
    del(&mut v, id, "p0", T0 + 3_000);
    let (found, _) = ids_in_file(&v.serialize(), P);
    assert!(found.len() >= 6, "setup: ids, prior pairs and markers");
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

/// Design §6: "Deleting an entry with a derived id also marks the field-form id of that value .. so
/// a value deleted after the upgrade does not return from a pre-upgrade file": directly, in both
/// directions (the stale side at 4 takes 5), and through a device that met the stale file at 4.
#[test]
fn f5_15_a_value_deleted_after_the_upgrade_does_not_return_from_a_pre_upgrade_file() {
    let (mut s, id, fid) = base(v4());
    set(&mut s, id, fid, "p1", T0 + 1_000);
    set(&mut s, id, fid, "p2", T0 + 2_000);
    let (mut a, stale) = (copy_as(&s, dev(0xa3)), copy_as(&s, dev(0xb3)));
    let mut c = copy_as(&s, dev(0xc3));
    edit(&mut c, id, T0 + 4_000, |i| i.title = "C".into());
    c.merge_from(&fresh(&stale)).unwrap();
    let ok = c.header().format_version == 4;
    assert!(ok, "setup: C met the stale file at 4");
    a.upgrade_format(&pw(P), T0).unwrap();
    del(&mut a, id, "p1", T0 + 3_000);
    for (n, v) in orders(&a, &stale).iter().chain(orders(&a, &c).iter()) {
        assert_eq!(v.header().format_version, 5, "{n}");
        assert!(!has(v, id, "p1"), "{n}: the deleted value is back");
        assert!(has(v, id, "p0") && value(v, id, fid) == "p2", "{n}");
    }
}

/// The §6 rule as built (owner decision 2026-12-19, `RULE 2026-12-19`): a pre-upgrade record of a
/// value whose record was deleted at 5 is dropped, so the value does not return when BOTH devices
/// replaced it at 4 at different stamps (two derived records of one value), also via a third.
#[test]
fn f5_16_a_pre_upgrade_record_of_a_deleted_value_is_dropped() {
    let (s, id, fid) = base(v4());
    let (mut a, mut b) = (copy_as(&s, dev(0xa6)), copy_as(&s, dev(0xb6)));
    set(&mut a, id, fid, "p1", T0 + 1_000);
    set(&mut b, id, fid, "p2", T0 + 2_000);
    let mut c = copy_as(&b, dev(0xc6));
    edit(&mut c, id, T0 + 2_500, |i| i.title = "C".into());
    a.upgrade_format(&pw(P), T0).unwrap();
    del(&mut a, id, "p0", T0 + 3_000);
    for (n, v) in orders(&a, &b)
        .iter()
        .chain(orders(&a, &merged(&b, &c)).iter())
    {
        assert!(!has(v, id, "p0"), "{n}: the deleted value p0 is back");
        assert!(value(v, id, fid) == "p2" && has(v, id, "p1"), "{n}");
    }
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

/// 03 §4: "a format 4 backup into a vault at 5 restores, the vault and its file staying at 5"; the
/// replaced value is recorded and every value has an id.
#[test]
fn f5_34_a_format_4_backup_restores_into_a_vault_at_5() {
    let (s, id, fid) = base(v4());
    let mut a = fresh(&s);
    set(&mut a, id, fid, "p1", T0 + 1_000);
    a.upgrade_format(&pw(P), T0).unwrap();
    edit(&mut a, id, T0 + 2_000, |i| i.title = "after".into());
    let b = fresh(&s);
    assert_eq!(b.header().format_version, 4);
    a.restore_content_from(&b, RestoreSource::SameKey, T0 + 3_000)
        .unwrap();
    let ok = (a.header().format_version, version_of(&a.serialize())) == (5, 5);
    assert!(ok);
    assert!(a.get(id).unwrap().title == "site" && value(&a, id, fid) == "p0");
    let ok = has(&a, id, "p1") && all_have_ids(&a);
    assert!(ok, "replaced value or ids");
}

/// 03 §4, design §6: a format 5 backup into a vault below 5 is `UnsupportedVersion(5)` and nothing
/// changes.
#[test]
fn f5_35_a_format_5_backup_into_a_vault_at_4_is_refused() {
    let (s, id, _) = base(v4());
    let (mut a, mut b) = (fresh(&s), fresh(&s));
    b.upgrade_format(&pw(P), T0).unwrap();
    edit(&mut b, id, T0 + 1_000, |i| i.title = "from 5".into());
    let (before, h) = (fresh(&a), header_of(&a));
    let r = a.restore_content_from(&fresh(&b), RestoreSource::SameKey, T0 + 2_000);
    assert!(matches!(r, Err(VaultError::UnsupportedVersion(5))));
    let ok = same(&a, &before) && header_of(&a) == h;
    assert!(ok, "a refused restore changed it");
    assert_eq!(version_of(&a.serialize()), 4);
}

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

// ---------------------------------------------------------------------------------------------
// Keys across versions (02 merge `StaleKeyEpoch`; 03 §5 "Key epoch", "Upgrade stamp")
// ---------------------------------------------------------------------------------------------

/// Two device copies of one v4 state with one item.
fn twins() -> (V, V) {
    pair(&base(v4()).0, 13)
}
fn reopen(v: &V, p: &str) -> V {
    let mut x = open(&v.serialize(), p).unwrap();
    x.set_device_id(v.device_id());
    x
}
/// `into` (password `ip`) merges `from` (password `fp`), both fresh from unlock.
fn merge_pw(into: &V, ip: &str, from: &V, fp: &str) -> Result<V, VaultError> {
    let mut x = reopen(into, ip);
    x.merge_from(&reopen(from, fp)).map(|_| x)
}

/// 02 `StaleKeyEpoch`: "when the two format versions differ and the vault at the newer one carries
/// the lesser `key_epoch`" (A rotated at 4; B stale and upgraded), or "the two `key_epoch`s are
/// equal and the two vaults run on different vault keys" (B upgraded and rotated; A changed
/// password and key at 4); "in either direction; nothing is changed".
#[test]
fn f5_37_stale_key_epoch_in_the_two_documented_cases() {
    for equal_epochs in [false, true] {
        let (mut a, mut b) = twins();
        b.upgrade_format(&pw(P), T0).unwrap();
        let pa = if equal_epochs {
            b.rotate_vault_key(&pw(P), T0 + 1_000).unwrap();
            let kdf = KdfParams::for_tests();
            a.change_password_and_rotate(&pw(P), &pw(P2), kdf, T0 + 2_000)
                .unwrap();
            P2
        } else {
            a.rotate_vault_key(&pw(P), T0 + 1_000).unwrap();
            P
        };
        let want = if equal_epochs {
            (4, 1, 5, 1)
        } else {
            (4, 1, 5, 0)
        };
        let got = (
            a.header().format_version,
            a.key_epoch(),
            b.header().format_version,
            b.key_epoch(),
        );
        assert_eq!(got, want, "setup");
        for (into, ip, from, fp) in [(&a, pa, &b, P), (&b, P, &a, pa)] {
            let mut x = reopen(into, ip);
            let (h, before) = (header_of(&x), fresh(&x));
            let r = x.merge_from(&reopen(from, fp));
            let ok = matches!(r, Err(VaultError::StaleKeyEpoch));
            assert!(ok, "equal {equal_epochs}");
            let ok = header_of(&x) == h && same(&x, &before);
            assert!(ok, "a refusal changed it");
        }
    }
}

/// 02: "the vault at the OLDER format version is upgraded first, then the merge goes through, by the
/// epoch in the first case and by the ordinary header rule .. (later `slots_modified_at`) in the
/// second"; 03 §5 "the later change wins in both orders". Both cases, both orders: every item, A's
/// key (rotated, or changed later), A's password.
#[test]
fn f5_38_after_the_older_side_upgrades_the_later_key_wins_in_both_orders() {
    for equal_epochs in [false, true] {
        let (mut a, mut b) = twins();
        b.upgrade_format(&pw(P), T0).unwrap();
        let pa = if equal_epochs {
            b.rotate_vault_key(&pw(P), T0 + 1_000).unwrap();
            let kdf = KdfParams::for_tests();
            a.change_password_and_rotate(&pw(P), &pw(P2), kdf, T0 + 2_000)
                .unwrap();
            P2
        } else {
            a.rotate_vault_key(&pw(P), T0 + 1_000).unwrap();
            P
        };
        add(&mut a, "from A", T0 + 3_000);
        add(&mut b, "from B", T0 + 3_000);
        a.upgrade_format(&pw(pa), T0 + 9_000_000).unwrap();
        let tag = a.local_state_tag();
        for (n, x) in [
            ("A<-B", merge_pw(&a, pa, &b, P)),
            ("B<-A", merge_pw(&b, P, &a, pa)),
        ] {
            let x = x.expect(n);
            let ok = x.local_state_tag() == tag;
            assert!(ok, "{equal_epochs} {n}: not A's key");
            let ok = titles(&x) == ["from A", "from B", "site"];
            assert!(ok, "{equal_epochs} {n}");
            let ok = open(&x.serialize(), pa).is_ok();
            assert!(ok, "{equal_epochs} {n}: A's password");
        }
    }
}

/// 02 `upgrade_format` / 03 §5 "Upgrade stamp": the header is stamped at its own
/// `slots_modified_at` + 1 whatever `now` is, so a real slot change made later elsewhere (a
/// password change on a copy at 5) still wins, in both orders.
#[test]
fn f5_39_the_upgrade_stamps_one_past_the_old_stamp_whatever_now() {
    let (mut a, mut b) = twins();
    let s = a.header().slots_modified_at.expect("a stamped header");
    a.upgrade_format(&pw(P), u64::MAX / 4).unwrap();
    assert_eq!(a.header().slots_modified_at, Some(s + 1));
    b.upgrade_format(&pw(P), T0).unwrap();
    b.change_password(&pw(P), &pw(P2), KdfParams::for_tests(), s + 1_000)
        .unwrap();
    for (n, x) in [
        ("A<-B", merge_pw(&a, P, &b, P2)),
        ("B<-A", merge_pw(&b, P2, &a, P)),
    ] {
        let file = x.unwrap().serialize();
        let ok = open(&file, P2).is_ok() && open(&file, P).is_err();
        assert!(ok, "{n}: later change lost");
    }
}

/// 02: "Two vaults on one key at two versions merge as before (the upgrade of a twin, a password or
/// slot change without a rotation ...)": no refusal, the result is at 5 with both sides' items, on
/// the one key.
#[test]
fn f5_40_mixed_versions_on_one_key_merge() {
    let (mut a, mut b) = twins();
    let tag = a.local_state_tag();
    a.change_password(&pw(P), &pw(P2), KdfParams::for_tests(), T0 + 1_000)
        .unwrap();
    add(&mut a, "from A", T0 + 2_000);
    b.upgrade_format(&pw(P), T0).unwrap();
    add(&mut b, "from B", T0 + 2_000);
    for (n, x) in [
        ("A<-B", merge_pw(&a, P2, &b, P)),
        ("B<-A", merge_pw(&b, P, &a, P2)),
    ] {
        let x = x.expect(n);
        let ok = x.header().format_version == 5 && x.local_state_tag() == tag;
        assert!(ok, "{n}");
        assert_eq!(titles(&x), ["from A", "from B", "site"], "{n}");
    }
}

// ---------------------------------------------------------------------------------------------
// vault-sync (03 §3, §4, §5 "Key epoch", "Two passwords", §6)
// ---------------------------------------------------------------------------------------------

fn bin(pkg: &Path) -> PathBuf {
    pkg.join("vault.bin")
}
/// One Mac on its own copy of `file`, unlocked with `FIXTURE_PW`, backups in the test's dir.
fn mac(dir: &Path, side: &str, d: Uuid, file: &[u8]) -> (PathBuf, SyncedVault) {
    let pkg = dir.join(side).join("test.vault");
    std::fs::create_dir_all(pkg.join("attachments")).unwrap();
    std::fs::write(bin(&pkg), file).unwrap();
    let mut v = SyncedVault::open(&pkg, d, Arc::new(NoopHooks)).unwrap();
    v.set_backups_dir(Some(dir.join(format!("local-{side}"))));
    v.unlock(&pw(FIXTURE_PW)).unwrap();
    v.start_watching().unwrap();
    (pkg, v)
}
fn stage(v: &mut SyncedVault, title: &str) {
    let t = dev::now_ms();
    v.edit(|x| x.insert(Item::new(title, Uuid::nil(), t), t))
        .unwrap();
}
fn put(v: &mut SyncedVault, title: &str) {
    stage(v, title);
    v.save().unwrap();
}
fn sync_edit(v: &mut SyncedVault, f: impl FnOnce(&mut V) -> Result<(), VaultError>) {
    v.edit(f).unwrap().unwrap();
}
fn up(v: &mut V) -> Result<(), VaultError> {
    v.upgrade_format(&pw(FIXTURE_PW), dev::now_ms())
}
/// Two Macs on one version 4 file holding "A1".
fn two_macs(dir: &Path) -> (PathBuf, SyncedVault, PathBuf, SyncedVault) {
    let (pa, mut a) = mac(dir, "a", dev(0xa0), &fixture("v4-empty.vault"));
    put(&mut a, "A1");
    let (pb, b) = mac(dir, "b", dev(0xb0), &std::fs::read(bin(&pa)).unwrap());
    (pa, a, pb, b)
}
/// The provider: `from`'s file lands in `to_pkg` as `name` (`vault.bin` replaces it); `to` reacts.
fn deliver(from: &Path, to_pkg: &Path, to: &mut SyncedVault, name: &str) -> PathBuf {
    let (dest, tmp) = (to_pkg.join(name), to_pkg.join(".delivery.tmp"));
    std::fs::copy(bin(from), &tmp).unwrap();
    std::fs::rename(&tmp, &dest).unwrap();
    to.simulate_signal_overflow_for_tests();
    while to.poll() > 0 {}
    dest
}
fn s_titles(v: &SyncedVault) -> Vec<String> {
    titles(v.vault().unwrap())
}
fn session(v: &SyncedVault) -> (u16, u64) {
    let h = v.vault().unwrap().header();
    (h.format_version, h.key_epoch)
}
fn on_disk(pkg: &Path) -> (u16, u64) {
    let b = std::fs::read(bin(pkg)).unwrap();
    let h = LockedVault::parse(&b).unwrap().header().clone();
    (h.format_version, h.key_epoch)
}
fn tag(v: &SyncedVault) -> [u8; 32] {
    v.vault().unwrap().local_state_tag()
}

/// 03 §5 "Across format versions": R1 (the stale upgrade replaces the rotated Mac's file) and R2
/// (the rotated file replaces the stale upgrade's, which holds an unsaved edit): re-entering the
/// password ends merged at 5 on the rotated key with every item; the other Mac follows.
#[test]
fn f5_41_sync_r1_and_r2_end_merged_on_the_rotated_key() {
    for r1 in [true, false] {
        let d = tempdir();
        let (pa, mut a, pb, mut b) = two_macs(d.path());
        sync_edit(&mut a, |v| {
            v.rotate_vault_key(&pw(FIXTURE_PW), dev::now_ms())
        });
        put(&mut a, "A2");
        sync_edit(&mut b, up);
        put(&mut b, "B1");
        assert!((on_disk(&pa), on_disk(&pb)) == ((4, 1), (5, 0)), "setup");
        let rotated = tag(&a);
        let mut want = vec!["A1", "A2", "B1"];
        let (x, px, y, py) = match r1 {
            true => (&mut a, &pa, &mut b, &pb),
            false => {
                stage(&mut b, "B2");
                want.push("B2");
                (&mut b, &pb, &mut a, &pa)
            }
        };
        deliver(py, px, x, "vault.bin");
        x.unlock(&pw(FIXTURE_PW))
            .expect("re-entering the password merges");
        let ok = s_titles(x) == want && session(x) == (5, 1) && tag(x) == rotated;
        assert!(ok, "r1 {r1}");
        x.save().unwrap();
        assert_eq!(on_disk(px), (5, 1));
        deliver(px, py, y, "vault.bin");
        if r1 {
            y.unlock(&pw(FIXTURE_PW))
                .expect("the stale Mac re-unlocks on the rotated key");
        }
        let ok = s_titles(y) == want && session(y) == (5, 1) && tag(y) == rotated;
        assert!(ok, "r1 {r1}");
    }
}

/// 03 §5 "Two passwords": A changed password and key at 4; B's stale upgrade (old password) reaches
/// A. A's own password upgrades A's session (`SessionUpgraded`) and the file's password then
/// merges; the file's password first is `StaleKeyEpoch { upgraded: false }` and changes nothing.
/// Both orders end on A's key and new password with every item.
#[test]
fn f5_42_sync_two_password_entries_end_on_the_later_change() {
    for file_pw_first in [false, true] {
        let d = tempdir();
        let (pa, mut a, pb, mut b) = two_macs(d.path());
        sync_edit(&mut b, up);
        put(&mut b, "B1");
        std::thread::sleep(std::time::Duration::from_millis(20));
        sync_edit(&mut a, |v| {
            let (kdf, now) = (KdfParams::for_tests(), dev::now_ms());
            v.change_password_and_rotate(&pw(FIXTURE_PW), &pw(P2), kdf, now)
        });
        put(&mut a, "A2");
        let a_key = tag(&a);
        deliver(&pb, &pa, &mut a, "vault.bin");
        if file_pw_first {
            let e = a.unlock(&pw(FIXTURE_PW)).unwrap_err();
            let ok = matches!(e, SyncError::StaleKeyEpoch { upgraded: false });
            assert!(ok, "{e}");
            assert_eq!(session(&a), (4, 1), "the refusal changed the session");
        }
        let e = a.unlock(&pw(P2)).unwrap_err();
        assert!(matches!(e, SyncError::SessionUpgraded), "{e}");
        assert!(session(&a) == (5, 1) && tag(&a) == a_key);
        a.unlock(&pw(FIXTURE_PW))
            .expect("the file's password merges");
        assert_eq!(s_titles(&a), ["A1", "A2", "B1"]);
        assert!(session(&a) == (5, 1) && tag(&a) == a_key, "not A's key");
        a.save().unwrap();
        let file = std::fs::read(bin(&pa)).unwrap();
        assert!(open(&file, P2).is_ok() && open(&file, FIXTURE_PW).is_err());
    }
}

/// 03 §6, design §7 ("tests for a format 4 conflict copy absorbed into a format 5 vault"): a
/// conflicted copy at the other version on our key is absorbed and deleted; a session at 5 stays
/// 5, a session at 4 takes 5.
#[test]
fn f5_43_sync_a_conflict_copy_at_the_other_version_is_absorbed() {
    for at_5 in [true, false] {
        let d = tempdir();
        let (pa, mut a, pb, mut b) = two_macs(d.path());
        sync_edit(&mut b, up);
        put(&mut b, "B1");
        put(&mut a, "A2");
        let (x, px, src) = if at_5 {
            (&mut b, &pb, &pa)
        } else {
            (&mut a, &pa, &pb)
        };
        let copy = deliver(src, px, x, "vault 2.bin");
        assert!(!copy.exists(), "session at 5 {at_5}: copy not absorbed");
        assert_eq!(s_titles(x), ["A1", "A2", "B1"], "session at 5 {at_5}");
        x.save().unwrap();
        assert_eq!((session(x).0, on_disk(px).0), (5, 5), "session at 5 {at_5}");
    }
}

/// 03 §4: a format 5 backup into a session below 5 is refused ("unsupported vault format version
/// 5", "checked before any copy is written": the file and the backups folder unchanged); a format
/// 4 backup into a session at 5 restores and the file stays at 5.
#[test]
fn f5_44_sync_restore_across_versions() {
    let d = tempdir();
    let (pa, mut a, pb, mut b) = two_macs(d.path());
    let snap4 = a.backup_now().unwrap();
    sync_edit(&mut b, up);
    put(&mut b, "B1");
    std::thread::sleep(std::time::Duration::from_millis(1_100)); // distinct backup names
    let made = b.backup_now().unwrap();
    let ver = |p: &Path| version_of(&std::fs::read(p).unwrap());
    assert!(made.file_name() != snap4.file_name() && (ver(&snap4), ver(&made)) == (4, 5));
    let (local, local_b) = (
        a.backups_vault_dir().unwrap(),
        b.backups_vault_dir().unwrap(),
    );
    let snap5 = local.join(made.file_name().unwrap());
    std::fs::copy(&made, &snap5).unwrap();
    let listing = |p: &Path| {
        let mut l: Vec<_> = std::fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        l.sort();
        l
    };
    let (disk, listed) = (std::fs::read(bin(&pa)).unwrap(), listing(&local));
    let e = a.restore_from(&snap5, &pw(FIXTURE_PW)).unwrap_err();
    let ok = matches!(e, SyncError::Vault(VaultError::UnsupportedVersion(5)));
    assert!(ok, "{e}");
    assert_eq!(e.to_string(), "unsupported vault format version 5");
    let ok = std::fs::read(bin(&pa)).unwrap() == disk && listing(&local) == listed;
    assert!(ok, "written");
    assert!(session(&a) == (4, 0) && !a.is_dirty());
    let ok = a
        .backups()
        .unwrap()
        .iter()
        .all(|x| x.kind == BackupKind::Snapshot);
    assert!(ok);
    let snap4b = local_b.join(snap4.file_name().unwrap());
    std::fs::copy(&snap4, &snap4b).unwrap();
    put(&mut b, "B2");
    b.restore_from(&snap4b, &pw(FIXTURE_PW))
        .expect("a v4 backup restores at 5");
    assert_eq!((session(&b).0, on_disk(&pb).0), (5, 5));
    assert!(s_titles(&b).contains(&"A1".to_string()));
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

/// Design §6: "by `vault upgrade` in the CLI", and no other command upgrades (a list and an add on
/// a v4 file keep 4); the upgrade keeps the content; a second run is a no-op.
#[test]
fn f5_45_cli_upgrade_takes_a_v4_fixture_to_5() {
    let d = tempdir();
    let pkg = d.path().join("u.vault");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(bin(&pkg), fixture("v4-basic.vault")).unwrap();
    let run = |args: &[&str]| assert_eq!(cli(&pkg, FIXTURE_PW, &[], args).0, 0, "{args:?}");
    run(&["list"]);
    run(&["add", "--title", "at four", "--username", "u"]);
    let at4 = std::fs::read(bin(&pkg)).unwrap();
    assert_eq!(version_of(&at4), 4, "list or add upgraded the file");
    run(&["upgrade", "--allow-weak"]);
    let at5 = std::fs::read(bin(&pkg)).unwrap();
    assert_eq!(version_of(&at5), 5);
    let (u4, u5) = (
        open(&at4, FIXTURE_PW).unwrap(),
        open(&at5, FIXTURE_PW).unwrap(),
    );
    let ok = snap_vault(&u4) == snap_vault(&u5) && all_have_ids(&u5);
    assert!(ok, "content or ids");
    run(&["upgrade", "--allow-weak"]);
    assert_eq!(version_of(&std::fs::read(bin(&pkg)).unwrap()), 5);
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
