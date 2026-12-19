//! Bug hunt 2026-11-30: the 02 calls added since the last hunt, written from the spec text
//! before reading the source: `change_password_and_rotate`, `attachment_refs`,
//! `replace_attachment_refs`, `replace_attachment_refs_and_rotate` (02 "keys" and "attachments";
//! 01 §3; 03 §1.2 phase 3). A passing check shows the behaviour on these inputs only.
use spec_checks::*;
use uuid::Uuid;
use vault_core::*;

const FPW: &str = FIXTURE_PW;

fn unlock_pw(b: &[u8], p: &str) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(b).and_then(|l| l.unlock(&pw(p)))
}
fn header_of(v: &UnlockedVault) -> Value {
    split(&v.serialize()).header
}
fn slot_kinds(h: &Value) -> Vec<String> {
    get(h, "slots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|s| get(s, "kind").unwrap().as_text().unwrap().to_string())
        .collect()
}
fn slot_ids(h: &Value) -> Vec<Vec<u8>> {
    get(h, "slots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|s| bytes_of(get(s, "id").unwrap()))
        .collect()
}

/// A vault (current version) with two password slots (same password, ledger-made), an enclave
/// slot and an opaque slot, and two items.
fn two_password_slots() -> Vec<u8> {
    use rand::RngCore;
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), dev);
    for k in 0..2u64 {
        let mut it = Item::new(format!("item {k}"), dev, 1_000 + k);
        it.fields.push(Field::new(
            "password",
            FieldKind::Password,
            pw("s"),
            1_000 + k,
        ));
        v.insert(it, 1_000 + k);
    }
    v.add_enclave_slot(&secrecy::SecretVec::new(vec![1u8; 32]), 1_500);
    let b = v.serialize();
    let raw = split(&b);
    let o = indep::open_file(&b, FPW);
    let mut h = raw.header.clone();
    if let Some(Value::Array(s)) = get_mut(&mut h, "slots") {
        let mut second = s[0].clone();
        let mut id = vec![0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        set(&mut second, "id", Value::Bytes(id));
        s.push(second);
        s.push(w1129::opaque_slot(0x42));
    }
    w1127::rewrap_password_slots(&mut h, &o.vault_key, raw.version, FPW);
    let recs: Vec<w1127::Rec> = o
        .items
        .iter()
        .map(|(id, ma, plain)| w1127::Rec {
            id: id.clone(),
            ma: *ma,
            plain: plain.clone(),
            extras: vec![],
        })
        .collect();
    w1127::seal_file(raw.version, &canon(h), &o.vault_key, &recs, &[])
}

/// 02 `change_password_and_rotate`: "verifies `old`, then a new vault key wrapped only under `new`
/// in one fresh password slot per password slot the header had; enclave, recovery and opaque slots
/// dropped; ... header stamped once; ... on any error the vault is exactly as before"; 01 §3 "no
/// file ever exists that has the new key under the old password".
#[test]
fn ap01_change_password_and_rotate() {
    let f = two_password_slots();
    let mut bad = vec![];
    let mut v = unlock_pw(&f, FPW).expect("ledger file with two password slots opens");
    let h0 = header_of(&v);
    assert_eq!(
        slot_kinds(&h0),
        vec!["password", "enclave", "password", "hwkey"]
    );
    let tag0 = v.local_state_tag();
    let snap0 = snap_vault(&v);
    // errors first: the vault must be exactly as before
    let bad_kdf = KdfParams {
        m_cost_kib: 7,
        t_cost: 1,
        p_cost: 1,
        salt: [3; 32],
    };
    let errs: Vec<(&str, Result<(), VaultError>)> = vec![
        (
            "wrong old",
            v.change_password_and_rotate(&pw("nope"), &pw("new pw"), KdfParams::for_tests(), 5_000),
        ),
        (
            "invalid kdf",
            v.change_password_and_rotate(&pw(FPW), &pw("new pw"), bad_kdf, 5_000),
        ),
    ];
    for (label, r) in &errs {
        if r.is_ok() {
            bad.push(format!("{label}: succeeded"));
        }
    }
    if header_of(&v) != h0 || v.local_state_tag() != tag0 || snap_vault(&v) != snap0 {
        bad.push("a failed change_password_and_rotate changed the vault".into());
    }
    // success
    v.change_password_and_rotate(&pw(FPW), &pw("new pw"), KdfParams::for_tests(), 6_000)
        .unwrap();
    let out = v.serialize();
    let h1 = split(&out).header;
    if slot_kinds(&h1) != vec!["password", "password"] {
        bad.push(format!(
            "slots after: {:?} (want two password slots)",
            slot_kinds(&h1)
        ));
    }
    let old_ids = slot_ids(&h0);
    let fresh = slot_ids(&h1)
        .iter()
        .filter(|id| !old_ids.contains(id))
        .count();
    eprintln!(
        "INFO {fresh} of {} new password slots have fresh ids",
        slot_ids(&h1).len()
    );
    if u64_of(get(&h1, "slots_modified_at").unwrap()) != 6_000 {
        bad.push(format!(
            "slots_modified_at {:?} (want the call's now, stamped once)",
            get(&h1, "slots_modified_at")
        ));
    }
    if unlock_pw(&out, FPW).is_ok() {
        bad.push("the old password opens the rotated file".into());
    }
    match unlock_pw(&out, "new pw") {
        Ok(u) => {
            if snap_vault(&u) != snap0 {
                bad.push("items changed".into());
            }
            if u.local_state_tag() == tag0 {
                bad.push("vault key unchanged (tag equal)".into());
            }
        }
        Err(e) => bad.push(format!("new password: {e:?}")),
    }
    // every password slot wraps the new key under the new password only
    let o = indep::open_file(&out, "new pw");
    let raw = split(&out);
    let kdf = get(&raw.header, "kdf").unwrap();
    for (label, p) in [("old", FPW), ("new", "new pw")] {
        let kek = indep::kek_password(
            p,
            &bytes_of(get(kdf, "salt").unwrap()),
            u64_of(get(kdf, "m_cost").unwrap()) as u32,
            u64_of(get(kdf, "t_cost").unwrap()) as u32,
            u64_of(get(kdf, "p_cost").unwrap()) as u32,
        );
        for s in get(&raw.header, "slots").unwrap().as_array().unwrap() {
            let opened = indep::open(
                &kek,
                &bytes_of(get(s, "nonce").unwrap()),
                &bytes_of(get(s, "wrapped_key").unwrap()),
                &indep::slot_aad(
                    raw.version,
                    &o.vault_id,
                    &bytes_of(get(s, "id").unwrap()),
                    "password",
                ),
            );
            match (label, opened) {
                ("old", Some(_)) => bad.push("a slot opens under the old password".into()),
                ("new", None) => {
                    bad.push("a password slot does not open under the new password".into())
                }
                ("new", Some(k)) if k != o.vault_key => {
                    bad.push("slots wrap different keys".into())
                }
                _ => {}
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

struct Fx {
    v: UnlockedVault,
    a: Uuid,
    b: Uuid,
    trashed: Uuid,
    stripped: Uuid,
    r1: AttachmentRef,
    r2: AttachmentRef,
    rb: AttachmentRef,
    rt: AttachmentRef,
    marker: Uuid,
}

fn fx() -> Fx {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), dev);
    let a = v.insert(Item::new("A", dev, 1_000), 1_000);
    let b = v.insert(Item::new("B", dev, 1_000), 1_000);
    let trashed = v.insert(Item::new("T", dev, 1_000), 1_000);
    let stripped = v.insert(Item::new("S", dev, 1_000), 1_000);
    let r1 = attachment::new_ref("one.txt", 3, 1_100).unwrap();
    let r2 = attachment::new_ref("two.txt", 2_000_000, 1_150).unwrap();
    let rb = attachment::new_ref("b.txt", 3, 1_100).unwrap();
    let rt = attachment::new_ref("t.txt", 3, 1_100).unwrap();
    let rs = attachment::new_ref("s.txt", 3, 1_100).unwrap();
    let rm = attachment::new_ref("gone.txt", 3, 1_100).unwrap();
    v.add_attachment_ref(a, r1.clone(), 1_100).unwrap();
    v.add_attachment_ref(a, r2.clone(), 1_150).unwrap();
    v.add_attachment_ref(b, rb.clone(), 1_100).unwrap();
    v.add_attachment_ref(b, rm.clone(), 1_100).unwrap();
    v.remove_attachment_ref(b, rm.id, 1_200).unwrap();
    v.add_attachment_ref(trashed, rt.clone(), 1_100).unwrap();
    v.add_attachment_ref(stripped, rs.clone(), 1_100).unwrap();
    v.delete(trashed, 1_300).unwrap();
    v.delete(stripped, 1_300).unwrap();
    v.delete_permanently(stripped, 1_400).unwrap();
    let r1id = r1.id;
    v.update(a, 1_500, |it| {
        it.icon = Some(ItemIcon {
            kind: "image".into(),
            value: r1id.to_string(),
            color: None,
            extras: Default::default(),
        })
    })
    .unwrap();
    Fx {
        v,
        a,
        b,
        trashed,
        stripped,
        r1,
        r2,
        rb,
        rt,
        marker: rm.id,
    }
}

/// 02 `attachment_refs`: "(item id, ref) for every reference, live items and tombstones that still
/// hold refs". A live item with two refs, a live item with one (and a removal marker), a trashed
/// item with one, a stripped tombstone (refs dropped).
#[test]
fn ap02_attachment_refs() {
    let f = fx();
    let mut got: Vec<(Uuid, Uuid)> = f.v.attachment_refs().map(|(i, r)| (i, r.id)).collect();
    got.sort();
    let mut want = vec![
        (f.a, f.r1.id),
        (f.a, f.r2.id),
        (f.b, f.rb.id),
        (f.trashed, f.rt.id),
    ];
    want.sort();
    assert_eq!(got, want, "attachment_refs");
    assert!(
        !got.iter().any(|(i, _)| *i == f.stripped),
        "a stripped tombstone holds no refs"
    );
}

/// 02 `replace_attachment_refs`: "(item, old attachment id, new ref): for each, the old ref is
/// removed with a removal marker and the new ref added, and an item icon of kind "image" whose
/// value is the old id is pointed at the new one; one stamp per item; works on tombstones that
/// still hold the ref (their `deleted_at` is untouched and they stay in the trash) ... Each
/// touched item is stamped once at `max(stamp(now, previous), added_at of every ref removed from
/// it)`, the markers get that stamp as `removed_at`, and a new ref's `added_at` is lowered to it if
/// it was higher ...; a lower one, the original date, is kept".
#[test]
fn ap03_replace_attachment_refs_success() {
    let mut f = fx();
    let mut bad = vec![];
    let n1 = attachment::new_ref("one.txt", 3, 1_100).unwrap();
    let n2 = attachment::new_ref("two.txt", 2_000_000, 99_999_999).unwrap();
    let nt = attachment::new_ref("t.txt", 3, 1_100).unwrap();
    let a_prev = f.v.get(f.a).unwrap().modified_at;
    let t_prev = f.v.get(f.trashed).unwrap().clone();
    let b_prev = f.v.get(f.b).unwrap().modified_at;
    let now = 5_000;
    f.v.replace_attachment_refs(
        &[
            (f.a, f.r1.id, n1.clone()),
            (f.a, f.r2.id, n2.clone()),
            (f.trashed, f.rt.id, nt.clone()),
        ],
        now,
    )
    .unwrap();
    let a = f.v.get(f.a).unwrap();
    let stamp = now.max(a_prev + 1);
    if a.modified_at != stamp {
        bad.push(format!(
            "A stamped {} (want one stamp, {stamp})",
            a.modified_at
        ));
    }
    let ids: Vec<Uuid> = a.attachments.iter().map(|r| r.id).collect();
    let mut want = vec![n1.id, n2.id];
    want.sort();
    let mut sorted_ids = ids.clone();
    sorted_ids.sort();
    if sorted_ids != want {
        bad.push(format!("A refs {ids:?}"));
    }
    let keys: Vec<(u64, Uuid)> = a.attachments.iter().map(|r| (r.added_at, r.id)).collect();
    let mut ks = keys.clone();
    ks.sort();
    if ks != keys {
        bad.push("A refs not sorted by (added_at, id)".into());
    }
    for r in &a.attachments {
        if r.id == n1.id && r.added_at != 1_100 {
            bad.push(format!("lower added_at not kept: {}", r.added_at));
        }
        if r.id == n2.id && r.added_at != a.modified_at {
            bad.push(format!(
                "higher added_at not lowered to the stamp: {}",
                r.added_at
            ));
        }
    }
    for old in [f.r1.id, f.r2.id] {
        match a.removed_attachments.iter().find(|m| m.id == old) {
            Some(m) if m.removed_at == a.modified_at => {}
            m => bad.push(format!("marker for {old}: {:?}", m.map(|m| m.removed_at))),
        }
    }
    match &a.icon {
        Some(ic) if ic.kind == "image" && ic.value == n1.id.to_string() => {}
        ic => bad.push(format!(
            "icon not pointed at the new id: {:?}",
            ic.as_ref().map(|i| (&i.kind, &i.value))
        )),
    }
    let t = f.v.get(f.trashed).unwrap();
    if t.deleted_at != t_prev.deleted_at {
        bad.push("tombstone deleted_at moved".into());
    }
    if !f.v.deleted_items().any(|i| i.id == f.trashed) {
        bad.push("tombstone left the trash".into());
    }
    if t.attachments.iter().map(|r| r.id).collect::<Vec<_>>() != vec![nt.id] {
        bad.push("tombstone refs".into());
    }
    if f.v.get(f.b).unwrap().modified_at != b_prev {
        bad.push("untouched item restamped".into());
    }
    // the result serialises and re-opens with equal items
    let out = f.v.serialize();
    match unlock_pw(&out, FPW) {
        Ok(u) => {
            if snap_vault(&u) != snap_vault(&f.v) {
                bad.push("round trip differs".into());
            }
        }
        Err(e) => bad.push(format!("reopen {e:?}")),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 02 `replace_attachment_refs`: "all or nothing: an unknown item, a missing old id, an invalid new
/// ref, or a new id equal to any reference or removal-marker id anywhere in the vault or to another
/// new id in the call leaves the vault unchanged." Each refused call carries a valid first swap so
/// a partial application would show.
#[test]
fn ap04_replace_attachment_refs_all_or_nothing() {
    let f0 = fx();
    let mut bad = vec![];
    let good = || attachment::new_ref("ok.txt", 3, 1_100).unwrap();
    let with_id = |id: Uuid| {
        let mut r = attachment::new_ref("dup.txt", 3, 1_100).unwrap();
        r.id = id;
        r
    };
    let mut invalid = attachment::new_ref("bad.txt", 3, 1_100).unwrap();
    invalid.chunk_nonces.clear();
    let shared = good();
    type RefCase = (&'static str, Vec<(Uuid, Uuid, AttachmentRef)>);
    let cases: Vec<RefCase> = vec![
        (
            "unknown item",
            vec![(f0.a, f0.r1.id, good()), (Uuid::new_v4(), f0.r2.id, good())],
        ),
        (
            "missing old id",
            vec![(f0.a, f0.r1.id, good()), (f0.a, Uuid::new_v4(), good())],
        ),
        (
            "old id on another item",
            vec![(f0.a, f0.r1.id, good()), (f0.a, f0.rb.id, good())],
        ),
        (
            "invalid new ref",
            vec![(f0.a, f0.r1.id, good()), (f0.a, f0.r2.id, invalid.clone())],
        ),
        (
            "new id = a ref elsewhere",
            vec![
                (f0.a, f0.r1.id, good()),
                (f0.a, f0.r2.id, with_id(f0.rb.id)),
            ],
        ),
        (
            "new id = its own old id",
            vec![
                (f0.a, f0.r1.id, good()),
                (f0.a, f0.r2.id, with_id(f0.r2.id)),
            ],
        ),
        (
            "new id = a trashed ref",
            vec![
                (f0.a, f0.r1.id, good()),
                (f0.a, f0.r2.id, with_id(f0.rt.id)),
            ],
        ),
        (
            "new id = a removal marker",
            vec![
                (f0.a, f0.r1.id, good()),
                (f0.a, f0.r2.id, with_id(f0.marker)),
            ],
        ),
        (
            "two equal new ids",
            vec![
                (f0.a, f0.r1.id, shared.clone()),
                (f0.a, f0.r2.id, shared.clone()),
            ],
        ),
        (
            "same old ref twice",
            vec![(f0.a, f0.r1.id, good()), (f0.a, f0.r1.id, good())],
        ),
    ];
    for (label, swaps) in cases {
        let mut f = fx_clone(&f0);
        let before = snap_vault(&f.v);
        let r = f.v.replace_attachment_refs(&swaps, 9_000);
        if r.is_ok() {
            bad.push(format!("{label}: accepted"));
        }
        if snap_vault(&f.v) != before {
            bad.push(format!("{label}: vault changed"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn fx_clone(f: &Fx) -> Fx {
    let b = f.v.serialize();
    let mut v = unlock_pw(&b, FPW).unwrap();
    v.set_device_id(f.v.device_id());
    Fx {
        v,
        a: f.a,
        b: f.b,
        trashed: f.trashed,
        stripped: f.stripped,
        r1: f.r1.clone(),
        r2: f.r2.clone(),
        rb: f.rb.clone(),
        rt: f.rt.clone(),
        marker: f.marker,
    }
}

/// A complete swap set: exactly the pairs of `attachment_refs()`, each once, each to a fresh ref.
fn complete_swaps(v: &UnlockedVault) -> Vec<(Uuid, Uuid, AttachmentRef)> {
    v.attachment_refs()
        .map(|(item, r)| (item, r.id, attachment::new_ref("x", 3, 1_100).unwrap()))
        .collect()
}

/// 02 `replace_attachment_refs_and_rotate` (security review 2026-12-04 I-35): "the swap and the
/// rotation (with the password change when `new` is given) as ONE all-or-nothing step"; the swap set
/// must name exactly the pairs of `attachment_refs()`, each once (empty only when the vault holds no
/// reference), else `ResealRefused(Missing | Unknown | Duplicate)` and nothing changes. A complete
/// set rotates atomically; a partial, an unknown and a duplicate entry are each refused and leave
/// key, header and items unchanged; a wrong password does not swap; `new` changes the password.
#[test]
fn ap05_replace_and_rotate_atomic() {
    let f0 = fx();
    let mut bad = vec![];
    let tag0 = f0.v.local_state_tag();
    let e0 = f0.v.key_epoch();
    let refs: Vec<(Uuid, Uuid)> = f0.v.attachment_refs().map(|(i, r)| (i, r.id)).collect();
    if refs.len() < 3 {
        bad.push(format!("fixture should hold several references: {refs:?}"));
    }
    let nr = || attachment::new_ref("x", 3, 1_100).unwrap();
    // each malformed set is refused with its own variant and changes nothing
    let full = complete_swaps(&f0.v);
    let mut partial = full.clone();
    let dropped = partial.remove(0);
    let mut unknown = full.clone();
    unknown.push((f0.a, Uuid::new_v4(), nr()));
    let mut unknown_item = full.clone();
    unknown_item.push((Uuid::new_v4(), full[0].1, nr()));
    let mut duplicate = full.clone();
    duplicate.push((full[0].0, full[0].1, nr()));
    for (label, set, want) in [
        ("partial", partial, "Missing"),
        ("one of several swapped", vec![full[0].clone()], "Missing"),
        ("unknown attachment", unknown, "Unknown"),
        ("unknown item", unknown_item, "Unknown"),
        ("duplicate", duplicate, "Duplicate"),
        ("empty with references", vec![], "Missing"),
    ] {
        let mut f = fx_clone(&f0);
        let before = snap_vault(&f.v);
        let h0 = header_of(&f.v);
        let tag = f.v.local_state_tag();
        let r =
            f.v.replace_attachment_refs_and_rotate(&set, &pw(FPW), None, None, 9_000);
        let kind = match &r {
            Err(VaultError::ResealRefused(x)) => format!("{x:?}"),
            other => format!("{other:?}"),
        };
        if !kind.starts_with(want) {
            bad.push(format!("{label}: {kind}, want ResealRefused({want})"));
        }
        if f.v.local_state_tag() != tag
            || f.v.key_epoch() != e0
            || snap_vault(&f.v) != before
            || header_of(&f.v) != h0
        {
            bad.push(format!("{label}: key, header or items changed"));
        }
    }
    if let Err(VaultError::ResealRefused(ResealRefusal::Missing { item, attachment })) = {
        let mut f = fx_clone(&f0);
        let set: Vec<_> = complete_swaps(&f.v).into_iter().skip(1).collect();
        f.v.replace_attachment_refs_and_rotate(&set, &pw(FPW), None, None, 9_000)
    } {
        if (item, attachment) != (full[0].0, full[0].1) {
            bad.push(format!(
                "Missing names {item}/{attachment}, want the dropped pair"
            ));
        }
    } else {
        bad.push("dropping the first pair is not Missing".into());
    }
    let _ = dropped;
    // complete set, wrong password
    {
        let mut f = fx_clone(&f0);
        let before = snap_vault(&f.v);
        let set = complete_swaps(&f.v);
        let r =
            f.v.replace_attachment_refs_and_rotate(&set, &pw("wrong"), None, None, 9_000);
        if r.is_ok() || snap_vault(&f.v) != before || f.v.local_state_tag() != tag0 {
            bad.push("wrong password: something changed".into());
        }
    }
    // complete set, password change
    {
        let mut f = fx_clone(&f0);
        let set = complete_swaps(&f.v);
        let r = f.v.replace_attachment_refs_and_rotate(
            &set,
            &pw(FPW),
            Some(&pw("after")),
            Some(KdfParams::for_tests()),
            9_000,
        );
        match r {
            Ok(()) => {
                let out = f.v.serialize();
                let all_new = set.iter().all(|(item, _, n)| {
                    f.v.items_including_deleted()
                        .find(|i| i.id == *item)
                        .is_some_and(|i| i.attachments.iter().any(|r| r.id == n.id))
                });
                let old_left =
                    f.v.attachment_refs()
                        .any(|(_, r)| refs.iter().any(|(_, o)| *o == r.id));
                if !all_new
                    || old_left
                    || f.v.local_state_tag() == tag0
                    || f.v.key_epoch() != e0 + 1
                {
                    bad.push(format!(
                        "success: old refs left {old_left}, rotated {}, epoch {}",
                        f.v.local_state_tag() != tag0,
                        f.v.key_epoch()
                    ));
                }
                if unlock_pw(&out, FPW).is_ok() || unlock_pw(&out, "after").is_err() {
                    bad.push("password not changed in the same step".into());
                }
            }
            Err(e) => bad.push(format!("complete swap + rotate: {e:?}")),
        }
    }
    // a vault with no reference: the empty set is allowed
    {
        let mut v = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), Uuid::new_v4());
        v.insert(Item::new("no refs", Uuid::new_v4(), 1_000), 1_000);
        let e = v.key_epoch();
        if let Err(x) = v.replace_attachment_refs_and_rotate(&[], &pw(FPW), None, None, 9_000) {
            bad.push(format!("empty swap on a vault with no references: {x:?}"));
        } else if v.key_epoch() != e + 1 {
            bad.push("empty swap did not rotate".into());
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §2 `key_epoch`: "a key of that name written into a version 3 file by someone else is an
/// ordinary unknown key (preserved and digest-bound like any other, and dropped by the upgrade to
/// 4, where the name becomes a known key and the epoch starts at 0)". A v3 file whose header
/// carries `key_epoch: 5` (sealed under the key): epoch reads 0; a plain save keeps version 3 and
/// the key verbatim; the saved file still passes the ledger's v3 binding; `upgrade_format` gives
/// version 4 with no `key_epoch` (epoch 0).
#[test]
fn ap06_key_epoch_in_v3_is_an_unknown_key() {
    let f = w1129::reseal(&fixture("v3-basic.vault"), FPW, |h| {
        set(h, "key_epoch", i(5))
    });
    let mut bad = vec![];
    let mut u = unlock_pw(&f, FPW).expect("v3 with key_epoch opens");
    if u.key_epoch() != 0 {
        bad.push(format!("epoch {}", u.key_epoch()));
    }
    let saved = u.serialize();
    let h = split(&saved).header;
    if version_of(&saved) != 3 || get(&h, "key_epoch").map(u64_of) != Some(5) {
        bad.push(format!(
            "plain save: version {}, key_epoch {:?} (want 3 and the unknown key kept)",
            version_of(&saved),
            get(&h, "key_epoch")
        ));
    }
    if let Err(e) = indep::try_open_file(&saved, FPW) {
        bad.push(format!("saved v3 file fails the ledger binding: {e}"));
    }
    u.upgrade_format(&pw(FPW), 9_000).unwrap();
    let up = u.serialize();
    // 2026-12-19, format 5 (01 §1, §9 "Version 5"): `upgrade_format` moves a file to 5; the epoch still starts at 0.
    if version_of(&up) != 5 || get(&split(&up).header, "key_epoch").is_some() || u.key_epoch() != 0
    {
        bad.push(format!(
            "upgrade: version {}, key_epoch {:?}, epoch {}",
            version_of(&up),
            get(&split(&up).header, "key_epoch"),
            u.key_epoch()
        ));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
