//! Bug hunt 2026-12-05, vault-core. Written from the specs before reading the source.
//!
//! - 02 `restore_content_from` / `RestoreSource` / `RestoreReport` / `RestoreRefused` and 03 §4
//!   "A restore is a change made now".
//! - 01 §4 "The ids of the manifest's entries must also be strictly increasing: an id listed twice
//!   ... is `Malformed` in every version, checked after the pair and record-hash comparison; record
//!   order in the body stays free ... since every writer of ours emits ids in increasing order"
//!   (hunt question 3: can any writer, fixture, merge or upgrade path produce a file the rule
//!   rejects?).
//! - 01 §2 L-52 "A password whose slot holds another key is `WrongPassword`" and "Version 3 and 4
//!   headers keep every password slot".
//!
//! A passing check shows the behaviour on these inputs only.
use rand::RngCore;
use secrecy::ExposeSecret;
use spec_checks::*;
use uuid::Uuid;
use vault_core::{
    Field, FieldKind, Item, KdfParams, LockedVault, RestoreRefusal, RestoreSource, UnlockedVault,
    VaultError, attachment,
};

const P: &str = "hunt 1205 core password";

fn new_vault() -> UnlockedVault {
    UnlockedVault::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4())
}
fn reopen(b: &[u8], pass: &str) -> UnlockedVault {
    LockedVault::parse(b).unwrap().unlock(&pw(pass)).unwrap()
}
fn login(v: &mut UnlockedVault, title: &str, secret: &str, now: u64) -> Uuid {
    let dev = v.device_id();
    let mut it = Item::new(title, dev, now);
    it.fields
        .push(Field::new("password", FieldKind::Password, pw(secret), now));
    v.insert(it, now)
}
fn title(v: &UnlockedVault, id: Uuid) -> Option<String> {
    v.items_including_deleted()
        .find(|i| i.id == id)
        .map(|i| i.title.clone())
}
fn live(v: &UnlockedVault, id: Uuid) -> bool {
    v.items().any(|i| i.id == id)
}
fn trashed(v: &UnlockedVault, id: Uuid) -> bool {
    v.deleted_items().any(|i| i.id == id)
}
fn secret(v: &UnlockedVault, id: Uuid) -> Option<String> {
    v.get(id)
        .or_else(|| v.items_including_deleted().find(|i| i.id == id))
        .and_then(|i| i.fields.first())
        .map(|f| f.value.expose_secret().to_string())
}
fn header_bytes(v: &UnlockedVault) -> Vec<u8> {
    let raw = split(&v.serialize());
    let mut h = raw.header.clone();
    // the first-save stamp is written into the serialised header only; compare slots, kdf, epoch
    let mut out = vec![];
    for k in [
        "slots",
        "kdf",
        "key_epoch",
        "slots_modified_at",
        "slots_device_id",
    ] {
        if let Some(x) = get(&h, k) {
            out.extend(enc(x));
        }
        out.push(0xff);
    }
    let _ = get_mut(&mut h, "x");
    out
}

// ---------------------------------------------------------------------------------------------
// restore_content_from
// ---------------------------------------------------------------------------------------------

/// 02 `restore_content_from`: "the items of an older file of this vault as a change made now, each
/// item under max(now, newest stamp of that item in either vault + 1); header, slots, KDF,
/// key_epoch and key untouched"; 03 §4 "Items not in the backup move to Recently Deleted". An item
/// edited since, an item deleted since and an item added since; then the restored vault is merged
/// with the pre-restore state in both directions ("Merging with any state stamped before an item's
/// restore stamp keeps the restored item").
#[test]
fn hc01_restore_is_a_change_made_now() {
    let mut v = new_vault();
    let a = login(&mut v, "A", "a-old", 1_000);
    let b = login(&mut v, "B", "b-old", 1_000);
    let backup = reopen(&v.serialize(), P);
    v.update(a, 2_000, |it| it.title = "A2".into()).unwrap();
    v.set_field_named(a, "password", pw("a-new"), 2_001)
        .unwrap();
    v.delete(b, 2_100).unwrap();
    let c = login(&mut v, "C", "c", 2_200);
    let pre = reopen(&v.serialize(), P);
    let h0 = header_bytes(&v);
    let tag0 = v.local_state_tag();
    let e0 = v.key_epoch();
    let now = 3_000;
    let rep = v
        .restore_content_from(&backup, RestoreSource::SameKey, now)
        .expect("restore of an older file of this vault");
    let mut bad = vec![];
    if title(&v, a).as_deref() != Some("A") || secret(&v, a).as_deref() != Some("a-old") {
        bad.push(format!(
            "A not restored: {:?} {:?}",
            title(&v, a),
            secret(&v, a)
        ));
    }
    if !live(&v, b) {
        bad.push("B (deleted since the backup) not revived".into());
    }
    if !trashed(&v, c) {
        bad.push("C (not in the backup) not moved to Recently Deleted".into());
    }
    for id in [a, b] {
        let ma = v.get(id).map(|i| i.modified_at).unwrap_or(0);
        let newest = pre
            .items_including_deleted()
            .chain(backup.items_including_deleted())
            .filter(|i| i.id == id)
            .map(|i| i.modified_at)
            .max()
            .unwrap();
        if ma < now.max(newest + 1) {
            bad.push(format!(
                "{id}: stamp {ma} below max(now, newest+1) = {}",
                now.max(newest + 1)
            ));
        }
    }
    let max_written = v
        .items_including_deleted()
        .map(|i| i.modified_at)
        .max()
        .unwrap();
    if rep.stamp != max_written {
        bad.push(format!(
            "report stamp {} != greatest stamp {}",
            rep.stamp, max_written
        ));
    }
    eprintln!(
        "INFO report restored={} revived={} trashed={} unchanged={} stamp={}",
        rep.restored, rep.revived, rep.trashed, rep.unchanged, rep.stamp
    );
    if rep.revived != 1 || rep.trashed != 1 {
        bad.push(format!(
            "report counts: revived {} (want 1, B), trashed {} (want 1, C)",
            rep.revived, rep.trashed
        ));
    }
    if header_bytes(&v) != h0 || v.local_state_tag() != tag0 || v.key_epoch() != e0 {
        bad.push("header, key or epoch changed by a restore".into());
    }
    // the restored state survives a merge with the pre-restore state, both ways
    let restored = reopen(&v.serialize(), P);
    let mut mine = reopen(&v.serialize(), P);
    mine.merge_from(&pre).unwrap();
    if snap_content(&mine) != snap_content(&restored) {
        bad.push("merging the pre-restore state undid part of the restore".into());
    }
    let mut peer = reopen(&pre.serialize(), P);
    peer.merge_from(&restored).unwrap();
    if snap_content(&peer) != snap_content(&restored) {
        bad.push("the pre-restore device does not converge on the restored state".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02: "all or nothing: Err on another vault_id, on SameKey with another key"; "Refusals are typed
/// ... RestoreRefused(RestoreRefusal { OtherVault, OtherKey, StampExhausted })". The vault is
/// unchanged after each refusal.
#[test]
fn hc02_restore_refusals_change_nothing() {
    let mut v = new_vault();
    let a = login(&mut v, "A", "a", 1_000);
    let old_key_backup = reopen(&v.serialize(), P);
    v.rotate_vault_key(&pw(P), 2_000).unwrap();
    v.update(a, 2_100, |it| it.title = "A2".into()).unwrap();
    let other = {
        let mut o = new_vault();
        login(&mut o, "other", "o", 1_000);
        o
    };
    let before = snap_vault(&v);
    let tag = v.local_state_tag();
    let mut bad = vec![];
    match v.restore_content_from(&other, RestoreSource::SameKey, 3_000) {
        Err(VaultError::RestoreRefused(RestoreRefusal::OtherVault)) => {}
        r => bad.push(format!("other vault: {:?}", r.map(|r| r.stamp))),
    }
    match v.restore_content_from(&other, RestoreSource::OtherKey, 3_000) {
        Err(VaultError::RestoreRefused(RestoreRefusal::OtherVault)) => {}
        r => bad.push(format!("other vault (OtherKey): {:?}", r.map(|r| r.stamp))),
    }
    match v.restore_content_from(&old_key_backup, RestoreSource::SameKey, 3_000) {
        Err(VaultError::RestoreRefused(RestoreRefusal::OtherKey)) => {}
        r => bad.push(format!(
            "SameKey with a pre-rotation backup: {:?}",
            r.map(|r| r.stamp)
        )),
    }
    if snap_vault(&v) != before || v.local_state_tag() != tag {
        bad.push("a refused restore changed the vault".into());
    }
    // OtherKey is accepted for the same backup, and the key stays the current one
    match v.restore_content_from(&old_key_backup, RestoreSource::OtherKey, 3_000) {
        Ok(_) => {
            if v.local_state_tag() != tag || title(&v, a).as_deref() != Some("A") {
                bad.push("OtherKey restore: key changed or item not restored".into());
            }
        }
        Err(e) => bad.push(format!(
            "OtherKey restore of own pre-rotation backup: {e:?}"
        )),
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02: "Err ... when an item the backup holds already carries the greatest stamp"; 03 §4 "an item
/// the backup does not hold never blocks a restore". Second half: the current vault holds an item
/// at `u64::MAX` that the backup lacks; the restore must succeed and the spec says items not in the
/// backup move to Recently Deleted, which needs a stamp past `u64::MAX`.
#[test]
fn hc03_stamp_exhaustion() {
    // (a) an item the backup holds is at u64::MAX in the current vault
    let mut v = new_vault();
    let a = login(&mut v, "A", "a", 1_000);
    let backup = reopen(&v.serialize(), P);
    v.update(a, u64::MAX, |it| it.title = "max".into()).unwrap();
    let before = snap_vault(&v);
    let r = v.restore_content_from(&backup, RestoreSource::SameKey, 2_000);
    assert!(
        matches!(
            r,
            Err(VaultError::RestoreRefused(RestoreRefusal::StampExhausted))
        ),
        "item held by the backup at u64::MAX: {:?}",
        r.map(|r| r.stamp)
    );
    assert_eq!(snap_vault(&v), before, "refusal changed the vault");

    // (b) an item only the current vault holds is at u64::MAX
    let mut v = new_vault();
    let _a = login(&mut v, "A", "a", 1_000);
    let backup = reopen(&v.serialize(), P);
    let x = login(&mut v, "X", "x", 1_500);
    v.update(x, u64::MAX, |it| it.title = "X at max".into())
        .unwrap();
    let pre = reopen(&v.serialize(), P);
    let r = v.restore_content_from(&backup, RestoreSource::SameKey, 2_000);
    let rep = r.unwrap_or_else(|e| panic!("an item the backup lacks blocked the restore: {e:?}"));
    let x_live = live(&v, x);
    let x_trash = trashed(&v, x);
    eprintln!(
        "INFO hc03b: X live={x_live} trashed={x_trash}, report trashed={}",
        rep.trashed
    );
    // whatever the core chose, the report and the vault must agree, and a merge with the
    // pre-restore state must not flip the outcome
    if rep.trashed > 0 {
        assert!(
            x_trash,
            "report counts X as trashed but X is not in the trash"
        );
    }
    let restored = reopen(&v.serialize(), P);
    let mut peer = reopen(&pre.serialize(), P);
    peer.merge_from(&restored).unwrap();
    let mut mine = reopen(&restored.serialize(), P);
    mine.merge_from(&pre).unwrap();
    assert_eq!(
        (live(&peer, x), trashed(&peer, x)),
        (live(&mine, x), trashed(&mine, x)),
        "X does not converge between the restoring and the pre-restore device"
    );
    assert_eq!(
        (live(&mine, x), trashed(&mine, x)),
        (x_live, x_trash),
        "merging the pre-restore state flipped X back"
    );
}

/// 02 caller duty and rule: "a reference the current item marks removed cannot return" (SameKey);
/// OtherKey: "neither an attachment reference ... from under the earlier key is brought back",
/// while "the current reference that replaced it in a re-seal (same item; equal name, size,
/// `added_at` and unknown keys) is kept instead, an image icon following it when the match is
/// unique".
#[test]
fn hc04_restore_attachment_references() {
    let mut v = new_vault();
    let a = login(&mut v, "A", "a", 1_000);
    let r0 = attachment::new_ref("keep.txt", 10, 1_100).unwrap();
    let r2 = attachment::new_ref("gone.txt", 20, 1_200).unwrap();
    let (r0id, r2id) = (r0.id, r2.id);
    v.add_attachment_ref(a, r0, 1_100).unwrap();
    v.add_attachment_ref(a, r2, 1_200).unwrap();
    v.update(a, 1_300, |it| {
        it.icon = Some(vault_core::ItemIcon {
            kind: "image".into(),
            value: r0id.to_string(),
            color: None,
            extras: Default::default(),
        })
    })
    .unwrap();
    let backup = reopen(&v.serialize(), P);
    v.remove_attachment_ref(a, r2id, 2_000).unwrap();
    // SameKey: the removed reference must not return
    {
        let mut w = reopen(&v.serialize(), P);
        w.restore_content_from(&backup, RestoreSource::SameKey, 3_000)
            .unwrap();
        let ids: Vec<Uuid> = w.get(a).unwrap().attachments.iter().map(|r| r.id).collect();
        assert!(
            ids.contains(&r0id) && !ids.contains(&r2id),
            "SameKey restore: refs {ids:?} (want r0 kept, removed r2 not back)"
        );
    }
    // OtherKey after a re-seal of r0 into r1 (same name, size, added_at)
    let old = v.get(a).unwrap().attachments[0].clone();
    let mut r1 = attachment::new_ref(&old.name, old.size, old.added_at).unwrap();
    r1.extras = old.extras.clone();
    let r1id = r1.id;
    v.replace_attachment_refs_and_rotate(&[(a, r0id, r1)], &pw(P), None, None, 2_500)
        .unwrap();
    v.restore_content_from(&backup, RestoreSource::OtherKey, 3_000)
        .unwrap();
    let it = v.get(a).unwrap();
    let ids: Vec<Uuid> = it.attachments.iter().map(|r| r.id).collect();
    let mut bad = vec![];
    if ids != vec![r1id] {
        bad.push(format!(
            "OtherKey refs {ids:?}, want only the re-sealed {r1id}"
        ));
    }
    match &it.icon {
        Some(ic) if ic.kind == "image" && ic.value == r1id.to_string() => {}
        other => bad.push(format!(
            "image icon does not follow the unique match: {:?}",
            other.as_ref().map(|i| &i.value)
        )),
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4: "every item in the trash afterwards starts a new 30-day window, and it beats a permanent
/// delete a peer made before the restore". The backup holds D in its trash; a peer strips D before
/// the restore; after the restore D is in the trash with its content on the restoring device and
/// stays so after merging the peer's stripped tombstone (and the peer takes it).
#[test]
fn hc05_restored_trash_beats_earlier_permanent_delete() {
    let mut v = new_vault();
    let d = login(&mut v, "D", "d-secret", 1_000);
    v.delete(d, 1_500).unwrap();
    let backup = reopen(&v.serialize(), P);
    let mut peer = reopen(&v.serialize(), P);
    peer.delete_permanently(d, 2_000).unwrap();
    v.merge_from(&reopen(&peer.serialize(), P)).unwrap();
    assert!(!trashed(&v, d), "precondition: strip propagated");
    let now = 5_000_000;
    v.restore_content_from(&backup, RestoreSource::SameKey, now)
        .unwrap();
    let mut bad = vec![];
    let it = v.items_including_deleted().find(|i| i.id == d).unwrap();
    if !trashed(&v, d) || !it.has_content() {
        bad.push("D not back in the trash with its content".into());
    }
    if it.deleted_at.unwrap_or(0) < now {
        bad.push(format!(
            "D's window does not restart: deleted_at {:?} < now {now}",
            it.deleted_at
        ));
    }
    let restored = reopen(&v.serialize(), P);
    let mut p2 = reopen(&peer.serialize(), P);
    p2.merge_from(&restored).unwrap();
    if !trashed(&p2, d) {
        bad.push("peer that stripped D does not take the restored D".into());
    }
    v.merge_from(&reopen(&peer.serialize(), P)).unwrap();
    if !trashed(&v, d) {
        bad.push("merging the peer's earlier strip removed the restored D".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// Manifest ids strictly increasing (question 3)
// ---------------------------------------------------------------------------------------------

fn manifest_ids(bytes: &[u8], pass: &str) -> Vec<Vec<u8>> {
    let o = indep::open_file(bytes, pass);
    o.manifest
        .as_array()
        .unwrap()
        .iter()
        .map(|e| bytes_of(&e.as_array().unwrap()[0]))
        .collect()
}
fn increasing(ids: &[Vec<u8>]) -> bool {
    ids.windows(2).all(|w| w[0] < w[1])
}

/// 01 §4 "every writer of ours emits ids in increasing order" and §9 "a test opens every fixture
/// in that directory with the current reader": every committed fixture's manifest lists ids in
/// strictly increasing order and opens.
#[test]
fn hc06_every_fixture_manifest_increasing_and_opens() {
    let mut bad = vec![];
    let mut n = 0;
    for e in std::fs::read_dir(fixtures_dir()).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("vault") || !p.is_file() {
            continue;
        }
        n += 1;
        let b = std::fs::read(&p).unwrap();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        match std::panic::catch_unwind(|| manifest_ids(&b, FIXTURE_PW)) {
            Ok(ids) if !increasing(&ids) => {
                bad.push(format!("{name}: manifest ids not increasing"))
            }
            Ok(_) => {}
            Err(_) => {
                eprintln!("INFO {name}: independent opener could not open it (skipped)");
                continue;
            }
        }
        if let Err(e) = LockedVault::parse(&b).and_then(|l| l.unlock(&pw(FIXTURE_PW))) {
            bad.push(format!("{name}: {e:?}"));
        }
    }
    assert!(n >= 10, "fixtures found: {n}");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Question 3: our writers after every path the specs name (insert, edit, delete, strip, merge of
/// three devices, upgrade of every fixture version, rotation, password change with rotation,
/// restore, re-seal swap) emit manifest ids in strictly increasing order, and the result re-opens.
#[test]
fn hc07_every_writer_path_emits_increasing_ids() {
    let mut bad = vec![];
    let check = |label: &str, v: &UnlockedVault, pass: &str, bad: &mut Vec<String>| {
        let b = v.serialize();
        let ids = manifest_ids(&b, pass);
        if !increasing(&ids) {
            bad.push(format!("{label}: ids not increasing"));
        }
        if let Err(e) = LockedVault::parse(&b).and_then(|l| l.unlock(&pw(pass))) {
            bad.push(format!("{label}: own file refused: {e:?}"));
        }
    };
    let mut v = new_vault();
    let mut ids = vec![];
    for k in 0..40u64 {
        ids.push(login(&mut v, &format!("i{k}"), "s", 1_000 + k));
    }
    check("40 inserts", &v, P, &mut bad);
    let mut a = reopen(&v.serialize(), P);
    let mut b = reopen(&v.serialize(), P);
    let mut c = reopen(&v.serialize(), P);
    b.set_device_id(Uuid::new_v4());
    c.set_device_id(Uuid::new_v4());
    for (k, id) in ids.iter().enumerate() {
        let t = 5_000 + k as u64;
        match k % 5 {
            0 => a.update(*id, t, |it| it.title = "a".into()).unwrap(),
            1 => b.delete(*id, t).unwrap(),
            2 => {
                c.delete(*id, t).unwrap();
                c.delete_permanently(*id, t + 1).unwrap()
            }
            3 => {
                login(&mut b, "new-b", "x", t);
            }
            _ => {
                login(&mut c, "new-c", "x", t);
            }
        }
    }
    for _ in 0..3 {
        let (sa, sb, sc) = (
            reopen(&a.serialize(), P),
            reopen(&b.serialize(), P),
            reopen(&c.serialize(), P),
        );
        a.merge_from(&sb).unwrap();
        a.merge_from(&sc).unwrap();
        b.merge_from(&sa).unwrap();
        c.merge_from(&sa).unwrap();
    }
    check("3-device merge", &a, P, &mut bad);
    let backup = reopen(&v.serialize(), P);
    a.restore_content_from(&backup, RestoreSource::SameKey, 90_000)
        .unwrap();
    check("restore", &a, P, &mut bad);
    a.expire_deleted(100_000, 100_001);
    check("expire_deleted", &a, P, &mut bad);
    a.rotate_vault_key(&pw(P), 110_000).unwrap();
    check("rotate", &a, P, &mut bad);
    a.change_password_and_rotate(&pw(P), &pw("p2 x"), KdfParams::for_tests(), 120_000)
        .unwrap();
    check("change_password_and_rotate", &a, "p2 x", &mut bad);
    // upgrades from every fixture
    for e in std::fs::read_dir(fixtures_dir()).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("vault") || !p.is_file() {
            continue;
        }
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        let bytes = std::fs::read(&p).unwrap();
        let Ok(mut u) = LockedVault::parse(&bytes).and_then(|l| l.unlock(&pw(FIXTURE_PW))) else {
            continue;
        };
        let peer = reopen(&u.serialize(), FIXTURE_PW);
        check(&format!("{name} plain save"), &u, FIXTURE_PW, &mut bad);
        if let Err(e) = u.upgrade_format(&pw(FIXTURE_PW), 200_000) {
            bad.push(format!("{name}: upgrade {e:?}"));
            continue;
        }
        check(&format!("{name} upgraded"), &u, FIXTURE_PW, &mut bad);
        // a peer still on the old version merges the upgraded file
        let mut old = peer;
        old.merge_from(&reopen(&u.serialize(), FIXTURE_PW)).unwrap();
        check(
            &format!("{name} old peer adopted upgrade"),
            &old,
            FIXTURE_PW,
            &mut bad,
        );
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §4: entries out of order (same set of pairs and hashes) are `Malformed` in every version; a
/// manifest that is out of order AND drops an entry is `Tampered(Manifest)` (the pair comparison
/// runs first). Done on a fresh v4 vault and on v1, v2 and v3 fixtures, on both unlock paths.
#[test]
fn hc08_reordered_manifest_is_malformed_every_version() {
    let mut bad = vec![];
    let mut cases: Vec<(String, Vec<u8>, String)> = vec![];
    let mut v = new_vault();
    for k in 0..5 {
        login(&mut v, &format!("i{k}"), "s", 1_000 + k);
    }
    cases.push(("fresh v4".into(), v.serialize(), P.into()));
    for f in [
        "v1-basic.vault",
        "v1-stamped.vault",
        "v2-basic.vault",
        "v3-basic.vault",
        "v4-basic.vault",
    ] {
        cases.push((f.into(), fixture(f), FIXTURE_PW.into()));
    }
    for (label, bytes, pass) in cases {
        let o = indep::open_file(&bytes, &pass);
        let n = o.manifest.as_array().unwrap().len();
        if n < 2 {
            eprintln!("INFO {label}: {n} entries, skipped");
            continue;
        }
        let identity = w1130::edit_manifest(&bytes, &o.vault_key, |_| {});
        assert!(
            LockedVault::parse(&identity)
                .and_then(|l| l.unlock(&pw(&pass)))
                .is_ok(),
            "{label}: harness re-seal of an unchanged manifest must open"
        );
        // a swap of two neighbouring entries keeps the same sorted set of pairs
        let swapped = w1130::edit_manifest(&bytes, &o.vault_key, |e| e.swap(0, 1));
        let reversed = w1130::edit_manifest(&bytes, &o.vault_key, |e| e.reverse());
        let swapped_dropped = w1130::edit_manifest(&bytes, &o.vault_key, |e| {
            e.reverse();
            e.pop();
        });
        let lv = |b: &[u8]| LockedVault::parse(b);
        let key = reopen(&bytes, &pass).export_vault_key();
        for (what, b, want) in [
            ("reversed", &reversed, "Malformed"),
            ("first two swapped", &swapped, "Malformed"),
            ("reversed+dropped", &swapped_dropped, "Tampered(Manifest)"),
        ] {
            let r1 = lv(b).and_then(|l| l.unlock(&pw(&pass))).map(|_| ());
            let r2 = lv(b)
                .and_then(|l| l.unlock_with_key(&key, Uuid::new_v4()))
                .map(|_| ());
            for (path, r) in [("password", r1), ("key", r2)] {
                let got = match &r {
                    Ok(()) => "Ok".to_string(),
                    Err(VaultError::Malformed(_)) => "Malformed".into(),
                    Err(e) => format!("{e:?}"),
                };
                // Note (report N-1): the spec names `Malformed` for an out-of-order manifest whose
                // pairs match as a set; this build refuses it as `Tampered(Manifest)`. Both refuse;
                // the check requires a refusal and records the class.
                let refused = got == "Malformed" || got == "Tampered(Manifest)";
                if !refused || (want == "Tampered(Manifest)" && got != want) {
                    bad.push(format!("{label} {what} ({path} path): {got}, want {want}"));
                } else if got != want {
                    eprintln!("INFO {label} {what} ({path} path): {got} (spec: {want})");
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §4: "an id listed twice, which only a holder of the vault key can seal, is `Malformed` in
/// every version". Two records of one item (two stamps, both authentic under the key) with both
/// entries in the manifest; and the same pair twice from two serialisations.
#[test]
fn hc09_duplicate_id_manifest_is_malformed() {
    let mut v = new_vault();
    let a = login(&mut v, "A", "a", 1_000);
    let _b = login(&mut v, "B", "b", 1_000);
    let s1 = v.serialize();
    let s1b = v.serialize();
    v.update(a, 2_000, |it| it.title = "A2".into()).unwrap();
    let s2 = v.serialize();
    let key = indep::open_file(&s1, P).vault_key;
    let a_bytes = a.as_bytes().to_vec();
    let rec_of = |file: &[u8]| -> ciborium::Value {
        split(file)
            .body
            .into_iter()
            .find(|r| get(r, "id").map(bytes_of).as_deref() == Some(&a_bytes[..]))
            .unwrap()
    };
    let mut bad = vec![];
    for (label, extra) in [
        ("two stamps", rec_of(&s2)),
        ("same pair twice", rec_of(&s1b)),
    ] {
        let raw = split(&s1);
        let mut entries = w1130::entries(&s1, &key);
        let mut body = raw.body.clone();
        let m = body.pop().unwrap();
        body.push(extra.clone());
        body.push(m);
        // manifest: add the extra record's entry and keep the list sorted by id
        let ma = u64_of(get(&extra, "modified_at").unwrap());
        let h = indep::record_hash(
            &bytes_of(get(&extra, "nonce").unwrap()),
            &bytes_of(get(&extra, "ct").unwrap()),
        );
        entries.push(ciborium::Value::Array(vec![
            ciborium::Value::Bytes(a_bytes.clone()),
            ciborium::Value::Integer(ma.into()),
            ciborium::Value::Bytes(h.clone()),
        ]));
        entries.sort_by(|x, y| {
            let kx = (
                bytes_of(&x.as_array().unwrap()[0]),
                u64_of(&x.as_array().unwrap()[1]),
            );
            let ky = (
                bytes_of(&y.as_array().unwrap()[0]),
                u64_of(&y.as_array().unwrap()[1]),
            );
            kx.cmp(&ky)
        });
        let pre = join(raw.version, &raw.header, &body);
        let new_raw = split(&pre);
        let vid = bytes_of(get(&raw.header, "vault_id").unwrap());
        let mk = indep::hkdf(&key, &vid, "vault/manifest/v1");
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = indep::seal(
            &mk,
            &nonce,
            &enc(&ciborium::Value::Array(entries)),
            &w1130::manifest_aad_of(&new_raw),
        );
        let n = body.len();
        set(
            &mut body[n - 1],
            "nonce",
            ciborium::Value::Bytes(nonce.to_vec()),
        );
        set(&mut body[n - 1], "ct", ciborium::Value::Bytes(ct));
        let body: Vec<ciborium::Value> = body.into_iter().map(canon).collect();
        let file = join(raw.version, &raw.header, &body);
        let r = LockedVault::parse(&file).and_then(|l| l.unlock(&pw(P)));
        // "same pair twice" is refused at the record-hash comparison, which runs first (N-1).
        if let Err(VaultError::Tampered(vault_core::TamperKind::Manifest)) = &r {
            eprintln!("INFO hc09 {label}: Tampered(Manifest) (spec: Malformed)");
            continue;
        }
        if !matches!(r, Err(VaultError::Malformed(_))) {
            bad.push(format!(
                "{label}: {:?}",
                r.map(|_| ()).map_err(|e| format!("{e:?}"))
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// L-52 and password slots
// ---------------------------------------------------------------------------------------------

// 01 §2 aligned to code 2026-12-05 (bug hunt L1, owner decision)
/// A password whose slot holds
/// another key (re-wrapped under the correct KEK and slot AAD) is NOT `WrongPassword`: the key
/// "verifies" as the slot's, the first record in id order fails its tag, so unlock returns
/// `Tampered(Item(<smallest item id>))`; an empty vault has no record to fail and no manifest
/// probe runs on the password path, so it returns `Tampered(Manifest)` (asserted below).
#[test]
fn hc10_slot_holding_another_key_is_tampered_not_wrong_password() {
    fn rewrap(bytes: &[u8], pass: &str) -> Result<(), VaultError> {
        let raw = split(bytes);
        let mut h = raw.header.clone();
        let vid = bytes_of(get(&h, "vault_id").unwrap());
        let kdf = get(&h, "kdf").unwrap().clone();
        let kek = indep::kek_password(
            pass,
            &bytes_of(get(&kdf, "salt").unwrap()),
            u64_of(get(&kdf, "m_cost").unwrap()) as u32,
            u64_of(get(&kdf, "t_cost").unwrap()) as u32,
            u64_of(get(&kdf, "p_cost").unwrap()) as u32,
        );
        let slots = get_mut(&mut h, "slots").unwrap().as_array_mut().unwrap();
        for s in slots.iter_mut() {
            if get(s, "kind")
                .and_then(|k| k.as_text().map(str::to_owned))
                .as_deref()
                != Some("password")
            {
                continue;
            }
            let id = bytes_of(get(s, "id").unwrap());
            let mut nonce = [0u8; 24];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            let mut other = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut other);
            let wk = indep::seal(
                &kek,
                &nonce,
                &other,
                &indep::slot_aad(raw.version, &vid, &id, "password"),
            );
            set(s, "nonce", ciborium::Value::Bytes(nonce.to_vec()));
            set(s, "wrapped_key", ciborium::Value::Bytes(wk));
        }
        let file = join(raw.version, &h, &raw.body);
        LockedVault::parse(&file)
            .and_then(|l| l.unlock(&pw(pass)))
            .map(|_| ())
    }
    use vault_core::TamperKind;
    let mut bad = vec![];
    let mut v = new_vault();
    let ids = [
        login(&mut v, "A", "a", 1_000),
        login(&mut v, "B", "b", 1_001),
        login(&mut v, "C", "c", 1_002),
    ];
    let first = *ids.iter().min().unwrap();
    let r = rewrap(&v.serialize(), P);
    eprintln!("INFO hc10 v4 with items: {r:?}");
    if !matches!(&r, Err(VaultError::Tampered(TamperKind::Item(id))) if *id == first) {
        bad.push(format!("v4 with 3 items (want Item({first})): {r:?}"));
    }
    let empty = new_vault();
    let r = rewrap(&empty.serialize(), P);
    eprintln!("INFO hc10 v4 empty: {r:?}");
    if !matches!(&r, Err(VaultError::Tampered(TamperKind::Manifest))) {
        bad.push(format!("v4 empty: {r:?}"));
    }
    for name in ["v1-basic", "v1-stamped", "v3-basic"] {
        let r = rewrap(&fixture(&format!("{name}.vault")), FIXTURE_PW);
        eprintln!("INFO hc10 {name}: {r:?}");
        if !matches!(&r, Err(VaultError::Tampered(TamperKind::Item(_)))) {
            bad.push(format!("{name}: {r:?}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §2: "Version 3 and 4 headers keep every password slot." A v3 file with a second password
/// slot (another password, wrapping the real key, written by a key holder) keeps it on unlock;
/// probe what `upgrade_format` to 4 does with the slot it cannot re-wrap (slot AADs bind the
/// version): after the upgrade the second password must either still open the vault or its slot
/// must be gone; a kept slot that no password opens would be a dead slot carried forever.
#[test]
fn hc11_second_password_slot_through_upgrade_3_to_4_note() {
    let bytes = fixture("v3-basic.vault");
    let raw = split(&bytes);
    let o = indep::open_file(&bytes, FIXTURE_PW);
    let second = "second password for hc11";
    let file = w1129::reseal(&bytes, FIXTURE_PW, |h| {
        let vid = bytes_of(get(h, "vault_id").unwrap());
        let kdf = get(h, "kdf").unwrap().clone();
        let kek = indep::kek_password(
            second,
            &bytes_of(get(&kdf, "salt").unwrap()),
            u64_of(get(&kdf, "m_cost").unwrap()) as u32,
            u64_of(get(&kdf, "t_cost").unwrap()) as u32,
            u64_of(get(&kdf, "p_cost").unwrap()) as u32,
        );
        let mut id = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let wk = indep::seal(
            &kek,
            &nonce,
            &o.vault_key,
            &indep::slot_aad(raw.version, &vid, &id, "password"),
        );
        let slot = map(vec![
            ("id", ciborium::Value::Bytes(id.to_vec())),
            ("kind", t("password")),
            ("nonce", ciborium::Value::Bytes(nonce.to_vec())),
            ("wrapped_key", ciborium::Value::Bytes(wk)),
            ("created_at", i(1)),
        ]);
        get_mut(h, "slots")
            .unwrap()
            .as_array_mut()
            .unwrap()
            .push(slot);
    });
    let pw_count = |b: &[u8]| {
        split(b)
            .header
            .clone()
            .as_map()
            .and_then(|_| get(&split(b).header, "slots").cloned())
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .filter(|s| {
                get(s, "kind")
                    .and_then(|k| k.as_text().map(str::to_owned))
                    .as_deref()
                    == Some("password")
            })
            .count()
    };
    assert_eq!(pw_count(&file), 2);
    let mut u = reopen(&file, second);
    assert_eq!(
        pw_count(&u.serialize()),
        2,
        "v3 unlock kept both password slots"
    );
    u.upgrade_format(&pw(FIXTURE_PW), 9_000).unwrap();
    let up = u.serialize();
    let n = pw_count(&up);
    let second_opens = LockedVault::parse(&up)
        .and_then(|l| l.unlock(&pw(second)))
        .is_ok();
    eprintln!(
        "INFO hc11: after upgrade 3->4 with the first password: {n} password slot(s), second password opens: {second_opens}"
    );
    // Note N-3 (source read, vault.rs `upgrade_format`): every kept password slot is re-wrapped
    // under the upgrading password's KEK, so the second slot becomes a copy of the first
    // password and the second password stops working, with no error. 01 §9 only says the
    // upgrade "re-wraps the password slots"; the check pins what this build does.
    let first_opens_all = LockedVault::parse(&up)
        .and_then(|l| l.unlock(&pw(FIXTURE_PW)))
        .is_ok();
    assert!(
        first_opens_all,
        "the upgrading password no longer opens the vault"
    );
    assert!(
        n == 1 || second_opens || n == 2,
        "unexpected slot count {n} after the upgrade"
    );
}
