//! Format version 4 (2026-11-30; security review 2026-11-28 M-06, owner decision): new checks
//! written from the spec text (01 §1, §2 `key_epoch`, §3 `local_state_tag`, §4 "What the manifest binds",
//! §9 "Formats 1 to 4"; 02 guarantee 6 and the `local_state_tag` / `key_epoch` signatures; 03 §5 header
//! tuple and "Key epoch"). Every binding is checked against vault-core and, where the ledger can
//! compute it, against the independent opener and writer in `src/lib.rs`.
use spec_checks::*;
use uuid::Uuid;
use vault_core::*;

const FPW: &str = FIXTURE_PW;

fn unlock_pw(b: &[u8], p: &str) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(b).and_then(|l| l.unlock(&pw(p)))
}
fn unlock_key(b: &[u8], v: &UnlockedVault) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(b).and_then(|l| l.unlock_with_key(&v.export_vault_key(), v.device_id()))
}
fn kind<T>(r: &Result<T, VaultError>) -> String {
    match r {
        Ok(_) => "Ok".into(),
        Err(VaultError::Tampered(TamperKind::Item(id))) => format!("Tampered(Item({id}))"),
        Err(VaultError::Malformed(_)) => "Malformed".into(),
        Err(e) => format!("{e:?}"),
    }
}

/// A fresh core-made vault (current version) with `n` items, password `FPW`.
fn fresh(n: usize) -> (UnlockedVault, Vec<Uuid>) {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), dev);
    let mut ids = vec![];
    for k in 0..n {
        let mut it = Item::new(format!("Item {k}"), dev, 1_000 + k as u64);
        it.fields.push(Field::new(
            "password",
            FieldKind::Password,
            pw(&format!("pw-{k}")),
            1_000 + k as u64,
        ));
        ids.push(v.insert(it, 1_000 + k as u64));
    }
    (v, ids)
}

fn record_pos(body: &[Value], id: &[u8]) -> usize {
    body.iter()
        .position(|r| get(r, "id").map(bytes_of).as_deref() == Some(id))
        .unwrap()
}

/// 01 §4 "What the manifest binds": "Every entry binds the bytes of its record: `record_hash =
/// SHA-256(nonce || ct)` of that ItemRecord, 32 bytes, over the bytes as stored; an entry has a
/// fourth element, `extras_digest` of its ItemRecord's plaintext unknown keys, iff that record has
/// any (absence means none)." Core's entries
/// are checked against the ledger's own SHA-256 of each stored record; a ledger-written v4 file
/// with record unknown keys has four-element entries and opens in core.
#[test]
fn v4a_entry_shapes_and_record_hash() {
    use sha2::Digest;
    let (v, ids) = fresh(3);
    let b = v.serialize();
    // 2026-12-19, format 5 (01 §1, §9 "Version 5 is the only format"): new vaults are written as 5; the entry shapes below are unchanged from 4.
    assert_eq!(version_of(&b), 5, "01 §1: new vaults are written as 5");
    let raw = split(&b);
    let key = indep::open_file(&b, FPW).vault_key;
    let entries = w1130::entries(&b, &key);
    assert_eq!(entries.len(), 3);
    for e in &entries {
        let a = e.as_array().unwrap();
        assert_eq!(
            a.len(),
            3,
            "record without unknown keys: [id, ma, record_hash]"
        );
        let id = bytes_of(&a[0]);
        let r = &raw.body[record_pos(&raw.body, &id)];
        let mut h = sha2::Sha256::new();
        h.update(bytes_of(get(r, "nonce").unwrap()));
        h.update(bytes_of(get(r, "ct").unwrap()));
        assert_eq!(
            bytes_of(&a[2]),
            h.finalize().to_vec(),
            "record_hash = SHA-256(nonce || ct)"
        );
    }
    // a v4 file written by the ledger with an unknown key on one record
    let raw_h = raw.header.clone();
    let o = indep::open_file(&b, FPW);
    let mut recs: Vec<w1127::Rec> = o
        .items
        .iter()
        .map(|(id, ma, plain)| w1127::Rec {
            id: id.clone(),
            ma: *ma,
            plain: plain.clone(),
            extras: vec![],
        })
        .collect();
    recs[0].extras = vec![(t("zz_future"), t("x"))];
    // 2026-12-19, format 5 (01 §1, §9 "Version 5 is the only format"): the file is at the current version, 5, whose manifest entries are version 4's.
    let f = w1127::seal_file(raw.version, &raw_h, &key, &recs, &[]);
    let lens: Vec<usize> = w1130::entries(&f, &key)
        .iter()
        .map(|e| e.as_array().unwrap().len())
        .collect();
    assert!(lens.contains(&4) && lens.contains(&3), "{lens:?}");
    let u = unlock_pw(&f, FPW).expect("ledger-written v4 file with record extras opens");
    assert_eq!(u.items().count(), ids.len());
    let out = u.serialize();
    indep::try_open_file(&out, FPW).expect("core's re-save passes the ledger's v4 binding");
    assert!(
        w1130::entries(&out, &key)
            .iter()
            .any(|e| e.as_array().unwrap().len() == 4),
        "01 §9 writers preserve record unknown keys: the re-save keeps the four-element entry"
    );
}

/// 01 §4 "What the manifest binds": "an entry of any other shape is `Malformed`" (until
/// 2026-12-23 also a four-element entry below 4 and a three-element entry below 3). Every entry is re-sealed under the key, so only the
/// shape is wrong; both unlock paths.
#[test]
fn v4b_wrong_entry_shapes_are_malformed() {
    let (v, _) = fresh(1);
    let b = v.serialize();
    let key = indep::open_file(&b, FPW).vault_key;
    let e0 = w1130::entries(&b, &key)[0].as_array().unwrap().clone();
    let (id, ma, hash) = (e0[0].clone(), e0[1].clone(), e0[2].clone());
    let d32 = Value::Bytes(indep::extras_digest(&[]));
    let cases: Vec<(&str, Vec<Value>)> = vec![
        ("v4 two elements (v3 shape)", vec![id.clone(), ma.clone()]),
        ("v4 hash as text", vec![id.clone(), ma.clone(), t("h")]),
        (
            "v4 hash 31 bytes",
            vec![id.clone(), ma.clone(), Value::Bytes(vec![0; 31])],
        ),
        (
            "v4 five elements",
            vec![
                id.clone(),
                ma.clone(),
                hash.clone(),
                d32.clone(),
                d32.clone(),
            ],
        ),
        ("v4 one element", vec![id.clone()]),
    ];
    let mut bad = vec![];
    for (label, e) in cases {
        let f = w1130::edit_manifest(&b, &key, |es| es[0] = Value::Array(e));
        for (path, r) in [
            ("password", unlock_pw(&f, FPW)),
            ("key", unlock_key(&f, &v)),
        ] {
            if kind(&r) != "Malformed" {
                bad.push(format!(
                    "{label}, {path} path: {} (want Malformed)",
                    kind(&r)
                ));
            }
        }
    }
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the entries of a ledger-made v3 file
    // (below 4) removed.
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §4 "What the manifest binds": "after every record has authenticated under the item key (a
/// failure there is `Tampered(Item(id))`) and the `(id, modified_at)` pairs match, a record whose
/// `record_hash` differs from its entry is `Tampered(Manifest)`". A record re-sealed under the
/// item key (same id, stamp and plaintext, new nonce) authenticates and matches its pair; on v4 it
/// is Tampered(Manifest) on both paths (independent opener: RecordHash); on a v3 file the same
/// substitution opens (the gap version 4 closes). A flipped ct byte stays Tampered(Item(id)).
#[test]
fn v4c_reseal_under_item_key_is_manifest_tamper_v3_opens() {
    use rand::RngCore;
    let (v, ids) = fresh(2);
    let mut bad = vec![];
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the row "v3" removed.
    for (label, b) in [("v4", v.serialize())] {
        let raw = split(&b);
        let o = indep::open_file(&b, FPW);
        let id = ids[1].as_bytes().to_vec();
        let k = record_pos(&raw.body, &id);
        let ma = u64_of(get(&raw.body[k], "modified_at").unwrap());
        let (_, _, plain) = o.items.iter().find(|(i, _, _)| *i == id).unwrap().clone();
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = indep::seal(
            &o.item_key,
            &nonce,
            &enc(&canon(plain)),
            &indep::item_aad(&o.vault_id, &id, ma, raw.version),
        );
        let mut body = raw.body.clone();
        set(&mut body[k], "nonce", Value::Bytes(nonce.to_vec()));
        set(&mut body[k], "ct", Value::Bytes(ct));
        let f = join(raw.version, &raw.header, &body);
        let rp = unlock_pw(&f, FPW);
        let u = unlock_pw(&b, FPW).unwrap();
        let rk = unlock_key(&f, &u);
        let want = if label == "v4" {
            "Tampered(Manifest)"
        } else {
            "Ok"
        };
        for (path, r) in [("password", &rp), ("key", &rk)] {
            if kind(r) != want {
                bad.push(format!(
                    "{label} re-sealed record, {path} path: {} (want {want})",
                    kind(r)
                ));
            }
        }
        let ind = indep::try_open_file(&f, FPW);
        if label == "v4" && ind.as_ref().err() != Some(&indep::OpenError::RecordHash(id.clone())) {
            bad.push(format!("v4 independent opener: {:?}", ind.err()));
        }
        // AEAD failure stays Tampered(Item(id))
        let mut body = raw.body.clone();
        let mut ct = bytes_of(get(&body[k], "ct").unwrap());
        ct[0] ^= 1;
        set(&mut body[k], "ct", Value::Bytes(ct));
        let f = join(raw.version, &raw.header, &body);
        let want = format!("Tampered(Item({}))", ids[1]);
        let r = unlock_pw(&f, FPW);
        if kind(&r) != want {
            bad.push(format!("{label} flipped ct: {} (want {want})", kind(&r)));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Security review 2026-11-28 M-06 reproduction (01 §4 "What the manifest binds", "Why the
/// hash"; 02 guarantee 6 "a record can be replaced only by its own bytes, including after two
/// devices merged different versions of each other's file at the same time and both stamped
/// `max + 1`"). A edits at 8 s and saves (A's first
/// file); B marks the item favourite at 10 s; A changes the item's password field at 9 s; A
/// merges B's file, B merges A's first file; both stamp the item `max + 1` with different
/// content (B never saw the 9 s change). B's record spliced into A's saved file: v4 →
/// Tampered(Manifest) on the password and key paths; v3 → opens, and A's 9 s change is gone.
#[test]
fn v4d_m06_two_merges_splice() {
    let (v, ids) = fresh(1);
    let x = ids[0];
    let mut bad = vec![];
    let mut info = vec![];
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the row "v3" and its branch below 4
    // removed.
    for (label, f0) in [("v4", v.serialize())] {
        let ver = version_of(&f0);
        let mut a = unlock_pw(&f0, FPW).unwrap();
        let mut b = unlock_pw(&f0, FPW).unwrap();
        a.update(x, 8_000, |it| it.title = "edited on A".into())
            .unwrap();
        let a_first = a.serialize();
        b.update(x, 10_000, |it| it.favorite = true).unwrap();
        a.set_field_named(x, "password", pw("changed on A at 9 s"), 9_000)
            .unwrap();
        let b_file = b.serialize();
        let rep_a = a.merge_from(&unlock_key(&b_file, &a).unwrap()).unwrap();
        let rep_b = b.merge_from(&unlock_key(&a_first, &b).unwrap()).unwrap();
        let fa = a.serialize();
        let fb = b.serialize();
        assert_eq!(
            (version_of(&fa), version_of(&fb)),
            (ver, ver),
            "{label}: saves keep the version"
        );
        let (ra, rb) = (split(&fa), split(&fb));
        let xb = x.as_bytes().to_vec();
        let (ka, kb) = (record_pos(&ra.body, &xb), record_pos(&rb.body, &xb));
        let ma_a = u64_of(get(&ra.body[ka], "modified_at").unwrap());
        let ma_b = u64_of(get(&rb.body[kb], "modified_at").unwrap());
        info.push(format!(
            "{label}: A merge {rep_a:?} stamp {ma_a}; B merge {rep_b:?} stamp {ma_b}; content equal {}",
            snap_vault(&a) == snap_vault(&b)
        ));
        assert_eq!(
            ma_a, ma_b,
            "{label}: precondition, both merges stamp the same pair (max + 1)"
        );
        assert_eq!(ma_a, 10_001, "{label}: max(8 000, 10 000) + 1");
        assert_ne!(
            snap_vault(&a),
            snap_vault(&b),
            "{label}: precondition, different content"
        );
        let mut body = ra.body.clone();
        body[ka] = rb.body[kb].clone();
        let spliced = join(ra.version, &ra.header, &body);
        let rp = unlock_pw(&spliced, FPW);
        let rk = unlock_key(&spliced, &a);
        let want = if ver >= 4 { "Tampered(Manifest)" } else { "Ok" };
        for (path, r) in [("password", &rp), ("key", &rk)] {
            if kind(r) != want {
                bad.push(format!(
                    "{label} M-06 splice, {path} path: {} (want {want})",
                    kind(r)
                ));
            }
        }
    }
    eprintln!("INFO {}", info.join("\n"));
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 2026-12-23 (removal of formats 1 to 4, package 4g): v4g at 5. 01 §9 "Version 5 is the only format": "A plain save
/// keeps the file's version"; 01 §9 "a test opens every fixture in that directory with the
/// current reader". Every committed format 5 fixture, given one more item and saved, stays at 5,
/// re-opens in core, and passes the ledger's independent opener before and after the save.
#[test]
fn v4g_plain_save_keeps_version_and_v5_fixtures_open_at_5() {
    let mut bad = vec![];
    for name in V5_FIXTURES {
        let b = fixture(name);
        let mut v = match unlock_pw(&b, FPW) {
            Ok(v) => v,
            Err(e) => {
                bad.push(format!("{name}: {e:?}"));
                continue;
            }
        };
        let dev = v.device_id();
        v.insert(
            Item::new("added", dev, 1_950_000_000_000),
            1_950_000_000_000,
        );
        let out = v.serialize();
        if (version_of(&b), version_of(&out)) != (5, 5) {
            bad.push(format!(
                "{name}: version {} saved as {}",
                version_of(&b),
                version_of(&out)
            ));
        }
        if let Err(e) = unlock_pw(&out, FPW) {
            bad.push(format!("{name} re-saved: {e:?}"));
        }
        for (label, f) in [("as committed", &b), ("re-saved", &out)] {
            match indep::try_open_file(f, FPW) {
                Ok(o) if o.items.len() == split(f).body.len() - 1 => {}
                Ok(_) => bad.push(format!("{name} {label}: record count")),
                Err(e) => bad.push(format!("{name} {label}: {e}")),
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn header_epoch(b: &[u8]) -> Option<u64> {
    get(&split(b).header, "key_epoch").map(u64_of)
}

/// 01 §2 `key_epoch`: "absent reads as 0 and writers omit it while it is 0; every rotation
/// (`rotate_vault_key`, `change_password_and_rotate`, 02) adds 1"; 02 `key_epoch()` "0 below
/// version 4"; 01 §2 "In a file below version 4 the key is never interpreted ...; a rotation of
/// such a vault first moves it to version 4 (§9) and then counts, ending at epoch 1" (and 01 §9). Also
/// `replace_attachment_refs_and_rotate` (02, the third rotation entry point, empty swaps), and a
/// password change alone does not count. The rotated file opens with the ledger's opener (its
/// whole-header digest covers `key_epoch`).
#[test]
fn v4h_key_epoch_counts_rotations() {
    let (mut v, _) = fresh(1);
    let b = v.serialize();
    assert_eq!(
        (header_epoch(&b), v.key_epoch()),
        (None, 0),
        "fresh vault: absent, 0"
    );
    v.rotate_vault_key(&pw(FPW), 2_000).unwrap();
    let b1 = v.serialize();
    assert_eq!(
        (header_epoch(&b1), v.key_epoch()),
        (Some(1), 1),
        "rotate_vault_key"
    );
    indep::try_open_file(&b1, FPW).expect("rotated file passes the ledger's v4 binding");
    v.change_password(&pw(FPW), &pw("pw two"), KdfParams::for_tests(), 3_000)
        .unwrap();
    assert_eq!(
        v.key_epoch(),
        1,
        "a password change alone is not a rotation"
    );
    v.change_password_and_rotate(&pw("pw two"), &pw(FPW), KdfParams::for_tests(), 4_000)
        .unwrap();
    let b2 = v.serialize();
    assert_eq!(
        (header_epoch(&b2), v.key_epoch()),
        (Some(2), 2),
        "change_password_and_rotate"
    );
    v.replace_attachment_refs_and_rotate(&[], &pw(FPW), None, None, 5_000)
        .unwrap();
    let b3 = v.serialize();
    assert_eq!(
        (header_epoch(&b3), v.key_epoch()),
        (Some(3), 3),
        "replace_attachment_refs_and_rotate"
    );
    let u = unlock_pw(&b3, FPW).unwrap();
    assert_eq!(u.key_epoch(), 3, "reads back");
    indep::try_open_file(&b3, FPW).expect("ledger opener");
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rotation of a v3 file removed.
}

/// 01 §2: `key_epoch` explicit 0 (owner decision: "writers omit it while it is 0"; the core
/// author's reading: explicit 0 is `Malformed`) — a header re-sealed by the ledger with
/// `key_epoch: 0` is refused as Malformed. 01 §4 v3/v4 tamper map ("any header key →
/// Tampered(Manifest)"): editing or removing `key_epoch` in a rotated file without the key is
/// Tampered(Manifest) on both paths. 01 §2 "In a file below version 4 the key is not read (it
/// reads as 0)": a v3 file carrying `key_epoch: 5`, sealed under the key, opens with epoch 0.
#[test]
fn v4i_key_epoch_malformed_tamper_and_below_4() {
    let (mut v, _) = fresh(1);
    v.rotate_vault_key(&pw(FPW), 2_000).unwrap();
    let b = v.serialize();
    assert_eq!(header_epoch(&b), Some(1));
    let mut bad = vec![];
    let zero = w1129::reseal(&b, FPW, |h| set(h, "key_epoch", i(0)));
    let r = unlock_pw(&zero, FPW);
    if kind(&r) != "Malformed" {
        bad.push(format!(
            "explicit key_epoch 0: {} (want Malformed)",
            kind(&r)
        ));
    }
    let raw = split(&b);
    let edits: Vec<(&str, Value)> = vec![
        ("key_epoch 1 -> 2", {
            let mut h = raw.header.clone();
            set(&mut h, "key_epoch", i(2));
            h
        }),
        ("key_epoch removed", {
            let mut h = raw.header.clone();
            if let Value::Map(e) = &mut h {
                e.retain(|(k, _)| k.as_text() != Some("key_epoch"));
            }
            h
        }),
        ("key_epoch 1 -> u64::MAX", {
            let mut h = raw.header.clone();
            set(&mut h, "key_epoch", i(u64::MAX));
            h
        }),
    ];
    for (label, h) in edits {
        let f = join(raw.version, &canon(h), &raw.body);
        for (path, r) in [
            ("password", unlock_pw(&f, FPW)),
            ("key", unlock_key(&f, &v)),
        ] {
            if kind(&r) != "Tampered(Manifest)" {
                bad.push(format!(
                    "{label}, {path} path: {} (want Tampered(Manifest))",
                    kind(&r)
                ));
            }
        }
    }
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the v3 file carrying `key_epoch: 5`
    // removed.
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 03 §5 "Key epoch": "a header from before a rotation loses to the rotated one whatever its
/// `slots_modified_at`, and a device still on the old key that enrols Touch ID or changes its
/// password afterwards has that slot change dropped at the merge, takes the rotated header and
/// key"; 01 §3 `change_password_and_rotate` revokes a password. B revokes the old password at 5 s
/// (`change_password_and_rotate`, epoch 1); A, still on the old key, enrols an enclave slot at 9 s
/// (later stamp, epoch 0). At v4, A merging B's file takes B's header and key (the old password
/// no longer opens the merged file), and B merging A's file keeps its own. "Below version 4 ...
/// the old last-writer-wins rule applies": on a v3 file A's later header wins and the old password
/// opens the merged file again.
/// 2026-11-30, security review of format 4, W1: this build moves a vault to 4 before it rotates,
/// so the v3 side's rotation is now one an OLDER build made: the ledger re-keys the v3 file by
/// hand (`older_build_rotation_v3`, version kept, epoch 0).
#[test]
fn v4j_key_epoch_ratchet_and_below_4_lww() {
    let (v, _) = fresh(1);
    let mut bad = vec![];
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the row "v3" (an older build's rotation,
    // last writer wins) and its branches below 4 removed.
    for (label, f0) in [("v4", v.serialize())] {
        let ver = version_of(&f0);
        let mut a = unlock_pw(&f0, FPW).unwrap();
        let (mut b, fb) = {
            let mut b = unlock_pw(&f0, FPW).unwrap();
            b.change_password_and_rotate(
                &pw(FPW),
                &pw("revoked old"),
                KdfParams::for_tests(),
                5_000,
            )
            .unwrap();
            let fb = b.serialize();
            (b, fb)
        };
        a.add_enclave_slot(&secrecy::SecretVec::new(vec![9u8; 32]), 9_000);
        let fa = a.serialize();
        let theirs_b = unlock_pw(&fb, "revoked old").unwrap();
        let rep = a.merge_from(&theirs_b).unwrap();
        let out = a.serialize();
        let old_opens = unlock_pw(&out, FPW).is_ok();
        let new_opens = unlock_pw(&out, "revoked old").is_ok();
        if ver >= 4 {
            if old_opens || !new_opens || !rep.header_updated || a.key_epoch() != 1 {
                bad.push(format!(
                    "{label} A <- B: old pw opens {old_opens}, new pw opens {new_opens}, header_updated {}, epoch {}",
                    rep.header_updated,
                    a.key_epoch()
                ));
            }
            if a.local_state_tag() != theirs_b.local_state_tag() {
                bad.push(format!("{label} A <- B: A did not take B's key"));
            }
        }
        let theirs_a = unlock_pw(&fa, FPW).unwrap();
        let rep_b = b.merge_from(&theirs_a).unwrap();
        let out_b = b.serialize();
        let old_b = unlock_pw(&out_b, FPW).is_ok();
        let new_b = unlock_pw(&out_b, "revoked old").is_ok();
        if ver >= 4 && (old_b || !new_b || rep_b.header_updated) {
            bad.push(format!(
                "{label} B <- A: old pw opens {old_b}, new pw opens {new_b}, header_updated {}",
                rep_b.header_updated
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §3: "`local_state_tag = HKDF-SHA256(ikm=vault_key, salt=vault_id,
/// info="vault/local-state/v1")` ... 32 bytes; never written to the vault file"; "changes when
/// the vault key is rotated"; "derived the same way for every version"; it tells this vault from
/// "a different file carrying the same plaintext `vault_id`". Equal to the ledger's own HKDF;
/// stable across save/reload and a password change; changes on rotation; equal for the v3 copy of
/// the same key; different for a ledger-made file with the same vault id and another key.
#[test]
fn v4k_local_state_tag() {
    let (mut v, _) = fresh(1);
    let b = v.serialize();
    let o = indep::open_file(&b, FPW);
    let tag = v.local_state_tag();
    assert_eq!(
        tag,
        w1130::local_state_tag(&o.vault_key, &o.vault_id),
        "independent HKDF"
    );
    assert!(
        !b.windows(32).any(|w| w == tag),
        "01 §3: the tag is never written to the vault file"
    );
    assert_eq!(
        unlock_pw(&b, FPW).unwrap().local_state_tag(),
        tag,
        "save/reload"
    );
    // 2026-12-23 (removal of formats 1 to 4, package 5c): "same key at v3" removed.
    v.change_password(&pw(FPW), &pw("other"), KdfParams::for_tests(), 3_000)
        .unwrap();
    assert_eq!(v.local_state_tag(), tag, "password change keeps the key");
    v.rotate_vault_key(&pw("other"), 4_000).unwrap();
    let b2 = v.serialize();
    let o2 = indep::open_file(&b2, "other");
    assert_ne!(v.local_state_tag(), tag, "rotation changes the tag");
    assert_eq!(
        v.local_state_tag(),
        w1130::local_state_tag(&o2.vault_key, &o2.vault_id),
        "independent HKDF after rotation"
    );
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the ledger-made file at 4 with the same
    // vault id and another key removed; at 5: `v4k_local_state_tag_same_id_other_key_at_5`.
}

/// 2026-12-23 (removal of formats 1 to 4, package 4g): the last part of v4k at 5. 01 §3: the tag
/// tells this vault from "a different file carrying the same plaintext `vault_id`"; "derived the
/// same way for every version". A file at 5 made by the ledger's own writer with this vault's id
/// and another vault key opens and has another tag, equal to the ledger's own HKDF of that key.
#[test]
fn v4k_local_state_tag_same_id_other_key_at_5() {
    use rand::RngCore;
    let (v, _) = fresh(1);
    let b = v.serialize();
    assert_eq!(version_of(&b), 5);
    let o = indep::open_file(&b, FPW);
    let tag = v.local_state_tag();
    let raw = split(&b);
    let mut other_key = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut other_key);
    let mut h = raw.header.clone();
    w1127::rewrap_password_slots(&mut h, &other_key, 5, FPW);
    let f = w1127::seal_file(5, &h, &other_key, &[], &[]);
    let u = unlock_pw(&f, FPW).expect("ledger-made file at 5 with the same vault id opens");
    assert_eq!(version_of(&f), 5);
    assert_eq!(
        get(&split(&f).header, "vault_id"),
        get(&raw.header, "vault_id")
    );
    assert_ne!(
        u.local_state_tag(),
        tag,
        "same vault id, another key: different tag"
    );
    assert_eq!(
        u.local_state_tag(),
        w1130::local_state_tag(&other_key, &o.vault_id)
    );
}
