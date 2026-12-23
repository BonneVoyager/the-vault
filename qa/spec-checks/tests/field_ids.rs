//! Field identity (01 §4 Field.id, §9 version 2 and v1 derivation; 02 set_field / set_field_named /
//! remove_field / update diff / Item::field). Added 2026-10-31.
use secrecy::ExposeSecret;
use spec_checks::*;
use uuid::Uuid;
use vault_core::*;

const PW: &str = FIXTURE_PW;

fn unlock(b: &[u8]) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(b)?.unlock(&pw(PW))
}
fn ids_of(v: &UnlockedVault, item: Uuid) -> Vec<(String, Uuid)> {
    v.get(item)
        .unwrap()
        .fields
        .iter()
        .map(|f| (f.name.clone(), f.id))
        .collect()
}
/// 01 §4 "name ... NOT unique within an item and may be empty"; 02 Item::field "first non-Section
/// field whose name matches ASCII case-insensitively (an empty name never matches)"; set_field by
/// id edits exactly one field; history carries field_id (01 §4 HistoryEntry).
#[test]
fn fi05_duplicate_and_empty_names() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(PW), KdfParams::for_tests(), dev);
    let mut it = Item::new("dups", dev, 100);
    it.fields
        .push(Field::new("Password", FieldKind::Section, pw(""), 100));
    it.fields
        .push(Field::new("password", FieldKind::Password, pw("one"), 100));
    it.fields
        .push(Field::new("PASSWORD", FieldKind::Password, pw("two"), 100));
    it.fields
        .push(Field::new("", FieldKind::Text, pw("nameless"), 100));
    let ids: Vec<Uuid> = it.fields.iter().map(|f| f.id).collect();
    let mut uniq = ids.clone();
    uniq.sort();
    uniq.dedup();
    assert_eq!(uniq.len(), 4, "Field::new gives distinct ids");
    let id = v.insert(it, 100);
    let r = unlock(&v.serialize()).unwrap();
    let got: Vec<(String, Uuid)> = ids_of(&r, id);
    assert_eq!(
        got.iter().map(|x| x.1).collect::<Vec<_>>(),
        ids,
        "round trip keeps every same-named and empty-named field, in order"
    );
    let item = r.get(id).unwrap();
    assert_eq!(
        item.field("password").map(|f| f.id),
        Some(ids[1]),
        "Item::field skips Section, first match"
    );
    assert_eq!(
        item.field("pAsSwOrD").map(|f| f.id),
        Some(ids[1]),
        "ASCII case-insensitive"
    );
    assert!(item.field("").is_none(), "empty name never matches");
    assert_eq!(
        item.field_by_id(ids[2])
            .map(|f| f.value.expose_secret().as_str()),
        Some("two")
    );
    // set_field by id on the second password: only it changes, history carries its field_id
    v.set_field(id, ids[2], pw("two-b"), 200).unwrap();
    let it = v.get(id).unwrap();
    assert_eq!(it.field_by_id(ids[1]).unwrap().value.expose_secret(), "one");
    assert_eq!(
        it.field_by_id(ids[2]).unwrap().value.expose_secret(),
        "two-b"
    );
    assert_eq!(
        it.field_by_id(ids[1]).unwrap().modified_at,
        100,
        "sibling untouched"
    );
    let h: Vec<_> = it
        .history
        .iter()
        .map(|e| (e.value.expose_secret().clone(), e.field_id))
        .collect();
    assert_eq!(
        h,
        vec![("two".to_string(), Some(ids[2]))],
        "history entry with field_id"
    );
    let o = indep::open_file(&v.serialize(), PW);
    let hist = get(&o.items[0].2, "history").unwrap().as_array().unwrap();
    assert_eq!(
        bytes_of(get(&hist[0], "field_id").expect("01 §4 HistoryEntry.field_id written")),
        ids[2].as_bytes().to_vec()
    );
    // set_field_named on an empty name / unknown name -> FieldNotFound; on duplicates either the first
    // (02 "first non-Section field matching") or AmbiguousField, but never the Section or the second.
    assert!(matches!(
        v.set_field_named(id, "", pw("x"), 300),
        Err(VaultError::FieldNotFound)
    ));
    assert!(matches!(
        v.set_field_named(id, "nope", pw("x"), 300),
        Err(VaultError::FieldNotFound)
    ));
    match v.set_field_named(id, "password", pw("named"), 300) {
        Ok(()) => {
            let it = v.get(id).unwrap();
            assert_eq!(
                it.field_by_id(ids[1]).unwrap().value.expose_secret(),
                "named"
            );
            assert_eq!(
                it.field_by_id(ids[2]).unwrap().value.expose_secret(),
                "two-b"
            );
            assert_eq!(
                it.field_by_id(ids[0]).unwrap().value.expose_secret(),
                "",
                "section untouched"
            );
            eprintln!("INFO set_field_named on two same-named fields: edits the first");
        }
        Err(VaultError::AmbiguousField) => {
            eprintln!("INFO set_field_named on two same-named fields: AmbiguousField");
            let it = v.get(id).unwrap();
            assert_eq!(it.field_by_id(ids[1]).unwrap().value.expose_secret(), "one");
        }
        Err(e) => panic!("{e:?}"),
    }
    // unknown field id / unknown item
    assert!(matches!(
        v.set_field(id, Uuid::new_v4(), pw("x"), 400),
        Err(VaultError::FieldNotFound)
    ));
    assert!(v.set_field(Uuid::new_v4(), ids[1], pw("x"), 400).is_err());
}

/// 02 update: "It diffs fields by id against the pre-call copy: a field whose name, kind, value or
/// section changed without a bumped modified_at is bumped to now (a rename is an edit, not a
/// delete + add); an id that vanished gets a removed_fields marker stamped now; a re-added id is
/// stamped past its marker and the marker dropped; a duplicate id within an item is rejected and
/// the item restored."
#[test]
fn fi06_update_diff_by_id() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(PW), KdfParams::for_tests(), dev);
    let mut it = Item::new("u", dev, 100);
    for n in ["a", "b", "c"] {
        it.fields.push(Field::new(n, FieldKind::Text, pw(n), 100));
    }
    let ids: Vec<Uuid> = it.fields.iter().map(|f| f.id).collect();
    let id = v.insert(it, 100);
    // rename
    v.update(id, 1_000, |it| it.fields[0].name = "A2".into())
        .unwrap();
    let f = v.get(id).unwrap().field_by_id(ids[0]).unwrap();
    assert_eq!(
        (f.name.as_str(), f.modified_at),
        ("A2", 1_000),
        "rename keeps id and bumps stamp"
    );
    // kind change counts too
    v.update(id, 1_100, |it| it.fields[1].kind = FieldKind::Email)
        .unwrap();
    assert_eq!(
        v.get(id).unwrap().field_by_id(ids[1]).unwrap().modified_at,
        1_100,
        "kind change bumps"
    );
    // remove c
    let removed = v.get(id).unwrap().fields[2].clone();
    v.update(id, 2_000, |it| it.fields.retain(|f| f.id != ids[2]))
        .unwrap();
    let item = v.get(id).unwrap();
    assert_eq!(
        item.removed_fields
            .iter()
            .map(|t| (t.id, t.removed_at))
            .collect::<Vec<_>>(),
        vec![(ids[2], 2_000)],
        "removal marker stamped now"
    );
    assert_eq!(
        item.modified_at, 2_000,
        "item modified_at covers the removal"
    );
    // re-add the same id (e.g. undo) -> stamped past its marker, marker dropped
    v.update(id, 1_500, |it| it.fields.push(removed.clone()))
        .unwrap();
    let item = v.get(id).unwrap();
    let f = item.field_by_id(ids[2]).expect("re-added field present");
    assert!(
        f.modified_at > 2_000,
        "re-added field stamped past its marker: {}",
        f.modified_at
    );
    assert!(
        item.removed_fields.iter().all(|t| t.id != ids[2]),
        "marker dropped on re-add"
    );
    // duplicate id inside update -> rejected, item restored
    let snap = snap_item(v.get(id).unwrap());
    let r = v.update(id, 3_000, |it| {
        let d = it.fields[0].clone();
        it.title = "should not stick".into();
        it.fields.push(d);
    });
    assert!(r.is_err(), "duplicate id in update is rejected");
    assert_eq!(
        snap_item(v.get(id).unwrap()),
        snap,
        "item restored after rejected update"
    );
}

/// 02 remove_field "writes a removed_fields marker"; 01 §4 removed_fields "newest first, cap 64,
/// written only when non-empty"; 03 §5 (amended) the cap is applied by a merge, not a local removal.
#[test]
fn fi07_remove_field_markers_cap_and_order() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(PW), KdfParams::for_tests(), dev);
    let mut it = Item::new("r", dev, 100);
    for n in 0..80 {
        it.fields
            .push(Field::new(format!("f{n}"), FieldKind::Text, pw("x"), 100));
    }
    let ids: Vec<Uuid> = it.fields.iter().map(|f| f.id).collect();
    let id = v.insert(it, 100);
    let o = indep::open_file(&v.serialize(), PW);
    assert!(
        get(&o.items[0].2, "removed_fields").is_none(),
        "removed_fields omitted while empty"
    );
    assert!(matches!(
        v.remove_field(id, Uuid::new_v4(), 150),
        Err(VaultError::FieldNotFound)
    ));
    for (n, fid) in ids.iter().enumerate() {
        v.remove_field(id, *fid, 1_000 + n as u64).unwrap();
    }
    // Ported 2026-10-31 to the amended 03 §5: "Markers are never dropped by a local removal; a
    // merge caps them at 64 by dropping, oldest first, only markers whose field neither side
    // still holds."
    let item = v.get(id).unwrap();
    assert!(item.fields.is_empty());
    let rf: Vec<(Uuid, u64)> = item
        .removed_fields
        .iter()
        .map(|t| (t.id, t.removed_at))
        .collect();
    let all: Vec<(Uuid, u64)> = (0..80).rev().map(|n| (ids[n], 1_000 + n as u64)).collect();
    assert_eq!(rf, all, "80 local removals keep 80 markers, newest first");
    let o = indep::open_file(&v.serialize(), PW);
    let w = get(&o.items[0].2, "removed_fields")
        .expect("written when non-empty")
        .as_array()
        .unwrap();
    assert_eq!(w.len(), 80, "all 80 markers written before any merge");
    assert_eq!(
        bytes_of(get(&w[0], "id").unwrap()),
        ids[79].as_bytes().to_vec()
    );
    assert_eq!(u64_of(get(&w[0], "removed_at").unwrap()), 1_079);
    // a merge where both sides lack every field: the cap fires, the 64 newest stay
    let other = LockedVault::parse(&v.serialize())
        .unwrap()
        .unlock_with_key(&v.export_vault_key(), Uuid::new_v4())
        .unwrap();
    v.merge_from(&other).unwrap();
    let rf: Vec<(Uuid, u64)> = v
        .get(id)
        .unwrap()
        .removed_fields
        .iter()
        .map(|t| (t.id, t.removed_at))
        .collect();
    let want: Vec<(Uuid, u64)> = (16..80).rev().map(|n| (ids[n], 1_000 + n as u64)).collect();
    assert_eq!(
        rf, want,
        "after a merge where neither side holds the fields: 64 newest, newest first"
    );
    let o = indep::open_file(&v.serialize(), PW);
    assert_eq!(
        get(&o.items[0].2, "removed_fields")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        64
    );
    // markers purged with item tombstones (01 §4): purge removes the whole tombstoned item
    v.delete(id, 5_000).unwrap();
    assert_eq!(v.purge_tombstones_older_than(6_000), 1);
}

/// 01 §4 Field kind "section": "a visual heading; name is the heading text, value is empty and
/// ignored (core stores it as given); never sensitive; skipped by CSV export and search; set_field
/// on it writes no history". 02 FieldKind ALL has 10 entries incl. Section and Pin (Pin right
/// after Password, on-disk "pin", sensitive); Other is sensitive.
#[test]
fn fi08_section_kind() {
    assert_eq!(FieldKind::ALL.len(), 10);
    assert_eq!(FieldKind::parse("pin"), Some(FieldKind::Pin));
    assert_eq!(FieldKind::Pin.as_str(), "pin");
    assert!(FieldKind::Pin.is_sensitive());
    let pi = FieldKind::ALL
        .iter()
        .position(|k| *k == FieldKind::Password)
        .unwrap();
    assert_eq!(
        FieldKind::ALL[pi + 1],
        FieldKind::Pin,
        "Pin sits right after Password"
    );
    assert!(FieldKind::ALL.contains(&FieldKind::Section));
    assert!(!FieldKind::Section.is_sensitive());
    assert!(FieldKind::Password.is_sensitive() && FieldKind::Totp.is_sensitive());
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(PW), KdfParams::for_tests(), dev);
    let mut it = Item::new("Sectioned", dev, 100);
    it.fields.push(Field::new(
        "Zebrahead",
        FieldKind::Section,
        pw("SECTIONVALUEQQ"),
        100,
    ));
    it.fields
        .push(Field::new("username", FieldKind::Text, pw("bob"), 100));
    let sid = it.fields[0].id;
    let id = v.insert(it, 100);
    let r = unlock(&v.serialize()).unwrap();
    assert_eq!(
        r.get(id)
            .unwrap()
            .field_by_id(sid)
            .unwrap()
            .value
            .expose_secret(),
        "SECTIONVALUEQQ",
        "core stores it as given"
    );
    let o = indep::open_file(&v.serialize(), PW);
    assert_eq!(
        get(
            &get(&o.items[0].2, "fields").unwrap().as_array().unwrap()[0],
            "kind"
        ),
        Some(&t("section"))
    );
    // set_field on a section -> no history
    v.set_field(id, sid, pw("other"), 200).unwrap();
    assert!(
        v.get(id).unwrap().history.is_empty(),
        "no history for Section"
    );
    // search skips sections (value and heading)
    let q = |s: &str| {
        search(
            &v,
            &Query {
                text: s,
                tag: None,
                favorites_only: false,
            },
        )
        .len()
    };
    assert_eq!(q("other"), 0, "section value not searched");
    assert_eq!(
        q("Zebrahead"),
        0,
        "section heading not searched (01 §4 'skipped by ... search')"
    );
    // CSV export skips sections
    let csv = String::from_utf8(export_csv(&v).0.clone()).unwrap();
    assert!(
        !csv.contains("other") && !csv.contains("SECTIONVALUEQQ"),
        "section value exported: {csv}"
    );
    assert!(
        !csv.contains("Zebrahead"),
        "section heading exported: {csv}"
    );
    assert!(csv.contains("bob"));
}

/// 01 §4 created_at (v1.3): "writers omit the key when unknown, readers treat missing or null as
/// unknown and any other non-integer as Malformed"; 02 "Item::new sets Some(now)".
#[test]
fn fi09_created_at_shape() {
    let dev = Uuid::new_v4();
    let it = Item::new("c", dev, 1_234);
    assert_eq!(it.created_at, Some(1_234));
    let mut v = UnlockedVault::create(&pw(PW), KdfParams::for_tests(), dev);
    let a = v.insert(it, 1_234);
    let mut it2 = Item::new("none", dev, 5);
    it2.created_at = None;
    let b = v.insert(it2, 5);
    let o = indep::open_file(&v.serialize(), PW);
    for (iid, _, pt) in &o.items {
        if iid == a.as_bytes() {
            assert_eq!(get(pt, "created_at").map(u64_of), Some(1_234));
        } else if iid == b.as_bytes() {
            assert!(
                get(pt, "created_at").is_none(),
                "writer omits created_at when unknown"
            );
        }
    }
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the hand-built half at version 2
    // removed; at 5: `fi09_created_at_shape_at_5`.
}

/// 01 §4 icon (v1.2): "core validates types only; unknown keys inside the map are preserved;
/// writers omit the key when there is no icon, readers treat missing or null as none".
#[test]
fn fi10_icon_shape() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(PW), KdfParams::for_tests(), dev);
    let mut it = Item::new("i", dev, 10);
    let mut icon = ItemIcon::new("symbol", "key.fill");
    icon.color = Some("#ff0000".into());
    it.icon = Some(icon);
    let a = v.insert(it, 10);
    let b = v.insert(Item::new("none", dev, 10), 10);
    let r = unlock(&v.serialize()).unwrap();
    let ic = r.get(a).unwrap().icon.clone().unwrap();
    assert_eq!(
        (ic.kind.as_str(), ic.value.as_str(), ic.color.as_deref()),
        ("symbol", "key.fill", Some("#ff0000"))
    );
    assert!(r.get(b).unwrap().icon.is_none());
    let o = indep::open_file(&v.serialize(), PW);
    for (iid, _, pt) in &o.items {
        if iid == b.as_bytes() {
            assert!(get(pt, "icon").is_none(), "writer omits icon when none");
        }
    }
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the hand-built half at version 2
    // removed; at 5: `fi10_icon_shape_at_5`.
}

/// 01 §2 slot AAD binds format_version: flipping the version bytes of a v2 file to 1 (or a v1 file
/// to 2) must never open on any path (downgrade/upgrade by an attacker who can write the file).
#[test]
fn fi12_version_flip_never_opens() {
    let (mut v, _) = {
        let dev = Uuid::new_v4();
        let mut v = UnlockedVault::create(&pw(PW), KdfParams::for_tests(), dev);
        let mut it = Item::new("x", dev, 10);
        it.fields
            .push(Field::new("a", FieldKind::Text, pw("b"), 10));
        v.insert(it, 10);
        (v, ())
    };
    let kek = secrecy::SecretVec::new(vec![5u8; 32]);
    let sid = v.add_enclave_slot(&kek, 20);
    let key = v.export_vault_key();
    let mut bad = vec![];
    for (label, mut b, to) in [
        // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows `v1->2` and `v1-stamped->2`
        // (committed version 1 fixtures) removed.
        ("v2->1", v.serialize(), 1u16),
    ] {
        let fkey = if label == "v2->1" {
            Some(key.duplicate())
        } else {
            unlock(&b).ok().map(|u| u.export_vault_key())
        };
        b[4..6].copy_from_slice(&to.to_be_bytes());
        // 2026-12-23 (removal of formats 1 to 4, package 7c; 01 §1 "Versions read"): a label other
        // than 5 is refused at parse with the label the file claims, so no path is reached. The
        // old verdict was a parse that succeeded and an unlock that failed (`WrongPassword`).
        let l = match LockedVault::parse(&b) {
            Ok(l) => l,
            Err(VaultError::UnsupportedVersion(x)) if x == to => continue,
            Err(e) => {
                bad.push(format!(
                    "{label}: parse {e:?}, want UnsupportedVersion({to})"
                ));
                continue;
            }
        };
        bad.push(format!("{label}: parse accepted the label {to}"));
        if let Ok(u) = l.unlock(&pw(PW)) {
            bad.push(format!(
                "{label}: password path opened ({} items)",
                u.items().count()
            ));
        }
        if label == "v2->1" && l.unlock_with_kek(sid, &kek).is_ok() {
            bad.push(format!("{label}: kek path opened"));
        }
        if let Some(k) = fkey
            && l.unlock_with_key(&k, Uuid::new_v4()).is_ok()
        {
            bad.push(format!("{label}: key path opened"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// 2026-12-23 (removal of formats 1 to 4, package 4g): fi04, and the hand-built halves of fi09
// and fi10, ran on files at 2. The same sentences on files at 5 written by the ledger's own
// writer; every field carries a valid `rev` (01 §4 "required in version 5") so that the one
// defect in each case is the one under test.
// ---------------------------------------------------------------------------------------------

/// fi04 at 5: 01 §4 Field.id "required in version 2" (kept at 5): a field without id, with a
/// wrong-length id, a text, integer or null id, a 1 MB id, or two fields with one id are
/// `Malformed`, never a panic or a silent repair; the same file with good ids opens.
#[test]
fn fi04_field_id_required_and_typed_at_5() {
    let (ver, h, key) = empty_base(5);
    assert_eq!(ver, 5);
    let item = *Uuid::new_v4().as_bytes();
    let good = |n: &str| field5(*Uuid::new_v4().as_bytes(), n, "text", "v", 10);
    let without_id = |n: &str| {
        let mut f = good(n);
        if let Value::Map(e) = &mut f {
            e.retain(|(k, _)| k.as_text() != Some("id"));
        }
        f
    };
    let mut cases: Vec<(&str, Vec<Value>)> = vec![
        ("missing id", vec![good("a"), without_id("b")]),
        ("duplicate id", {
            let d = *Uuid::new_v4().as_bytes();
            vec![
                field5(d, "a", "text", "v", 10),
                field5(d, "b", "text", "v", 10),
            ]
        }),
    ];
    for (name, bad_id) in [
        ("15-byte id", Value::Bytes(vec![1; 15])),
        ("17-byte id", Value::Bytes(vec![1; 17])),
        ("text id", t("00000000-0000-4000-8000-000000000000")),
        ("int id", i(5)),
        ("null id", Value::Null),
        ("1 MB id", Value::Bytes(vec![9; 1 << 20])),
    ] {
        let mut f = good("x");
        set(&mut f, "id", bad_id);
        cases.push((name, vec![f]));
    }
    let mut bad = vec![];
    for (name, fields) in cases {
        let b = build_file(
            ver,
            &h,
            &key,
            &[(item, 10, item_plain("x", [1; 16], fields))],
        );
        let r = std::panic::catch_unwind(|| unlock(&b).map(|_| ()));
        match r {
            Err(_) => bad.push(format!("{name}: PANIC")),
            Ok(Ok(())) => bad.push(format!("{name}: accepted")),
            Ok(Err(VaultError::Malformed(_))) => {}
            Ok(Err(e)) => bad.push(format!("{name}: {e:?} (expected Malformed)")),
        }
    }
    let b = build_file(
        ver,
        &h,
        &key,
        &[(
            item,
            10,
            item_plain("x", [1; 16], vec![good("a"), good("a")]),
        )],
    );
    match unlock(&b) {
        Ok(u) if u.get(Uuid::from_bytes(item)).unwrap().fields.len() == 2 => {}
        other => bad.push(format!("control at 5: {:?}", other.err())),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// fi09 at 5 (hand-built half): 01 §4 `created_at` "readers treat missing or null as unknown and
/// any other non-integer as Malformed".
#[test]
fn fi09_created_at_shape_at_5() {
    let (ver, h, key) = empty_base(5);
    let mut bad = vec![];
    for (name, val, ok) in [
        ("null", Value::Null, Some(None)),
        ("int", i(77), Some(Some(77u64))),
        ("text", t("77"), None),
        ("negative", Value::Integer((-1).into()), None),
        ("float", Value::Float(1.5), None),
        ("bytes", Value::Bytes(vec![1]), None),
    ] {
        let id = *Uuid::new_v4().as_bytes();
        let mut pt = item_plain(
            "x",
            [1; 16],
            vec![field5(*Uuid::new_v4().as_bytes(), "a", "text", "v", 10)],
        );
        set(&mut pt, "created_at", val);
        let f = build_file(ver, &h, &key, &[(id, 10, pt)]);
        let r = std::panic::catch_unwind(|| {
            unlock(&f).map(|u| u.get(Uuid::from_bytes(id)).unwrap().created_at)
        });
        match (r, ok) {
            (Err(_), _) => bad.push(format!("{name}: PANIC")),
            (Ok(Ok(got)), Some(want)) if got == want => {}
            (Ok(Err(VaultError::Malformed(_))), None) => {}
            (Ok(other), want) => bad.push(format!(
                "{name}: got {:?}, want {want:?}",
                other.map_err(|e| format!("{e:?}"))
            )),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// fi10 at 5 (hand-built half): 01 §4 icon "core validates types only; unknown keys inside the
/// map are preserved; ... readers treat missing or null as none".
#[test]
fn fi10_icon_shape_at_5() {
    let (ver, h, key) = empty_base(5);
    let mut bad = vec![];
    let cases: Vec<(&str, Value, &str)> = vec![
        ("null", Value::Null, "none"),
        (
            "unknown inner key",
            map(vec![
                ("kind", t("logo")),
                ("value", t("github")),
                ("zz_future", Value::Array(vec![i(1)])),
            ]),
            "ok",
        ),
        (
            "no color",
            map(vec![("kind", t("logo")), ("value", t("github"))]),
            "ok",
        ),
        ("text", t("symbol"), "malformed"),
        (
            "kind int",
            map(vec![("kind", i(1)), ("value", t("x"))]),
            "malformed",
        ),
        (
            "color int",
            map(vec![
                ("kind", t("logo")),
                ("value", t("x")),
                ("color", i(3)),
            ]),
            "malformed",
        ),
    ];
    for (name, val, want) in cases {
        let id = *Uuid::new_v4().as_bytes();
        let mut pt = item_plain("x", [1; 16], vec![]);
        set(&mut pt, "icon", val.clone());
        let f = build_file(ver, &h, &key, &[(id, 10, pt)]);
        let r = std::panic::catch_unwind(|| {
            unlock(&f).map(|u| {
                (
                    u.get(Uuid::from_bytes(id)).unwrap().icon.clone(),
                    u.serialize(),
                )
            })
        });
        match (r, want) {
            (Err(_), _) => bad.push(format!("{name}: PANIC")),
            (Ok(Ok((None, _))), "none") => {}
            (Ok(Ok((Some(_), out))), "ok") => {
                let oo = indep::open_file(&out, PW);
                let got = get(&oo.items[0].2, "icon").cloned();
                if got != Some(canon(val.clone())) {
                    bad.push(format!("{name}: icon map not preserved: {got:?}"));
                }
            }
            (Ok(Err(VaultError::Malformed(_))), "malformed") => {}
            (Ok(other), want) => bad.push(format!(
                "{name}: got {:?}, want {want}",
                other
                    .map(|(i, _)| i.is_some())
                    .map_err(|e| format!("{e:?}"))
            )),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
