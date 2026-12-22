//! Format version 4 (2026-11-30; security review 2026-11-28 M-06, owner decision): new checks
//! written from the spec text (01 §1, §2 `key_epoch`, §3 `local_state_tag`, §4 "Version 4", §9
//! "Version 4"; 02 guarantee 6 and the `local_state_tag` / `key_epoch` signatures; 03 §5 header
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

/// The same vault state as a version 3 file made by the ledger's own writer (password slots
/// re-wrapped under the v3 slot AAD, every record re-sealed at 3).
fn as_v3_file(v: &UnlockedVault) -> Vec<u8> {
    let b = v.serialize();
    let raw = split(&b);
    let o = indep::open_file(&b, FPW);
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
    let mut h = raw.header.clone();
    w1127::rewrap_password_slots(&mut h, &o.vault_key, 3, FPW);
    w1127::seal_file(3, &h, &o.vault_key, &recs, &[])
}

fn record_pos(body: &[Value], id: &[u8]) -> usize {
    body.iter()
        .position(|r| get(r, "id").map(bytes_of).as_deref() == Some(id))
        .unwrap()
}

/// 01 §4 "Version 4": "An entry is `[id, modified_at, record_hash]`, or `[id, modified_at,
/// record_hash, extras_digest]` when the record has unknown keys, where `record_hash =
/// SHA-256(nonce || ct)` of that ItemRecord, 32 bytes, over the bytes as stored." Core's entries
/// are checked against the ledger's own SHA-256 of each stored record; a ledger-written v4 file
/// with record unknown keys has four-element entries and opens in core.
#[test]
fn v4a_entry_shapes_and_record_hash() {
    use sha2::Digest;
    let (v, ids) = fresh(3);
    let b = v.serialize();
    // 2026-12-19, format 5 (01 §1, §9 "Version 5"): new vaults are written as 5; the entry shapes below are unchanged from 4.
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
    // 2026-12-19, format 5 (01 §1, §9 "Version 5"): the file is at the current version, 5, whose manifest entries are version 4's.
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

/// 01 §4 "Version 4": "an entry of any other shape in a version 4 file, or a
/// four-element entry in a file below 4, is `Malformed`" (and 01 §4 v3: "a three-element entry in a
/// version 1 or 2 file is `Malformed`"). Every entry is re-sealed under the key, so only the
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
    // below 4: a v3 entry carrying a record hash and a digest (four elements)
    let v3b = as_v3_file(&v);
    let u3 = unlock_pw(&v3b, FPW).expect("ledger-made v3 file opens");
    let r3 = split(&v3b);
    let rec = &r3.body[0];
    let h3 = indep::record_hash(
        &bytes_of(get(rec, "nonce").unwrap()),
        &bytes_of(get(rec, "ct").unwrap()),
    );
    let f = w1130::edit_manifest(&v3b, &key, |es| {
        let a = es[0].as_array().unwrap().clone();
        es[0] = Value::Array(vec![
            a[0].clone(),
            a[1].clone(),
            Value::Bytes(h3.clone()),
            d32.clone(),
        ]);
    });
    for (path, r) in [
        ("password", unlock_pw(&f, FPW)),
        ("key", unlock_key(&f, &u3)),
    ] {
        if kind(&r) != "Malformed" {
            bad.push(format!(
                "v3 [id, ma, record_hash, digest], {path} path: {}",
                kind(&r)
            ));
        }
    }
    // a v3 entry [id, ma, record_hash] is read by the v3 rule (third element = extras digest of
    // a record that has none): never Ok.
    let f = w1130::edit_manifest(&v3b, &key, |es| {
        let a = es[0].as_array().unwrap().clone();
        es[0] = Value::Array(vec![a[0].clone(), a[1].clone(), Value::Bytes(h3.clone())]);
    });
    let r = unlock_pw(&f, FPW);
    eprintln!("INFO v3 [id, ma, record_hash]: {}", kind(&r));
    if r.is_ok() {
        bad.push("v3 [id, ma, record_hash] opened".into());
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §4 "Version 4": "after every record has authenticated under the item key (a failure there
/// is `Tampered(Item(id))` as before) and the `(id, modified_at)` pairs match, a record whose
/// `record_hash` differs from its entry is `Tampered(Manifest)`". A record re-sealed under the
/// item key (same id, stamp and plaintext, new nonce) authenticates and matches its pair; on v4 it
/// is Tampered(Manifest) on both paths (independent opener: RecordHash); on a v3 file the same
/// substitution opens (the gap version 4 closes). A flipped ct byte stays Tampered(Item(id)).
#[test]
fn v4c_reseal_under_item_key_is_manifest_tamper_v3_opens() {
    use rand::RngCore;
    let (v, ids) = fresh(2);
    let mut bad = vec![];
    for (label, b) in [("v4", v.serialize()), ("v3", as_v3_file(&v))] {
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

/// Security review 2026-11-28 M-06 reproduction (01 §4 "Version 4" "Why"; 02 guarantee 6 "a
/// record can be replaced only by its own bytes, including after two devices merged different
/// versions of each other's file at the same time and both stamped `max + 1` ... in files below 4
/// that case remains open and is the reason for the bump"). A edits at 8 s and saves (A's first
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
    for (label, f0) in [("v4", v.serialize()), ("v3", as_v3_file(&v))] {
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
        if ver < 4
            && let Ok(u) = &rp
        {
            let lost = u
                .get(x)
                .and_then(|it| it.fields.iter().find(|f| f.name == "password"))
                .map(|f| secrecy::ExposeSecret::expose_secret(&f.value).to_string());
            info.push(format!(
                "{label}: the spliced file opens with B's record (snap equals B's: {}); item password now {lost:?}",
                snap_vault(u) == snap_vault(&b)
            ));
            if snap_vault(u) != snap_vault(&b) {
                bad.push(format!("{label}: splice opened but not with B's record"));
            }
        }
    }
    eprintln!("INFO {}", info.join("\n"));
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §4 v3 / "Version 4" ("same AADs with the version in them"): the committed v4 fixtures
/// relabelled 3 and the v3 fixtures relabelled 4 open nothing on either path (WrongPassword, the
/// L1 rule), and relabelled 5 (above `FORMAT_VERSION`) are UnsupportedVersion(5).
#[test]
fn v4e_fixture_relabels_3_and_4() {
    let mut bad = vec![];
    for (name, to) in [
        ("v4-basic.vault", 3u16),
        ("v4-meta.vault", 3),
        ("v3-basic.vault", 4),
        ("v3-meta.vault", 4),
    ] {
        let b = fixture(name);
        let u = unlock_pw(&b, FPW).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let mut f = b.clone();
        f[4..6].copy_from_slice(&to.to_be_bytes());
        for (path, r) in [
            ("password", unlock_pw(&f, FPW)),
            ("key", unlock_key(&f, &u)),
        ] {
            if !matches!(r, Err(VaultError::WrongPassword)) {
                bad.push(format!("{name} → {to}, {path} path: {}", kind(&r)));
            }
        }
        let mut f = b.clone();
        f[4..6].copy_from_slice(&(FORMAT_VERSION + 1).to_be_bytes());
        // 2026-12-19, format 5 (01 §1, §9 "Version 5"): above `FORMAT_VERSION` is 6 now.
        if !matches!(
            LockedVault::parse(&f),
            Err(VaultError::UnsupportedVersion(6))
        ) {
            bad.push(format!("{name} → 6: {:?}", LockedVault::parse(&f).err()));
        }
    }
    assert_eq!(FORMAT_VERSION, 5, "01 §1: format_version 1 to 5");
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Plaintext keys starting `x_` / `zz` anywhere in the header (and its kdf and slot maps) and in
/// the body records (the fixtures' unknown-key spellings).
fn plaintext_unknown(b: &[u8]) -> Vec<String> {
    let raw = split(b);
    let mut out = vec![];
    let mut walk = |label: &str, m: &Value| {
        for k in w1129::keys(m) {
            if k.starts_with("x_") || k.starts_with("zz") {
                out.push(format!("{label}.{k}"));
            }
        }
    };
    walk("header", &raw.header);
    if let Some(k) = get(&raw.header, "kdf") {
        walk("kdf", k);
    }
    if let Some(Value::Array(s)) = get(&raw.header, "slots") {
        for (n, sl) in s.iter().enumerate() {
            walk(&format!("slot{n}"), sl);
        }
    }
    for (n, r) in raw.body.iter().enumerate() {
        walk(&format!("rec{n}"), r);
    }
    out
}

fn slot_kinds(b: &[u8]) -> Vec<String> {
    get(&split(b).header, "slots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|s| get(s, "kind").unwrap().as_text().unwrap().to_string())
        .collect()
}

/// 01 §9 "Version 4": "`upgrade_format` moves a file to 4 with the same contract as for 3
/// (non-password slots dropped, Touch ID re-enrolled; from below 3 the unauthenticated unknown
/// keys are dropped as before; from 3 nothing is dropped beyond the slots, since version 3
/// already binds every plaintext key)". 1→4, 2→4 and 3→4, each with an enclave slot added
/// first; the upgraded file passes the ledger's v4 binding and items are unchanged.
#[test]
fn v4f_upgrade_1_2_3_to_4_and_what_each_drops() {
    let mut bad = vec![];
    for name in [
        "v1-stamped.vault",
        "v2-basic.vault",
        "v3-basic.vault",
        "v3-meta.vault",
    ] {
        let b = fixture(name);
        let from = version_of(&b);
        let mut v = unlock_pw(&b, FPW).unwrap();
        v.add_enclave_slot(&secrecy::SecretVec::new(vec![7u8; 32]), 1_800_000_000_000);
        let before = v.serialize();
        assert_eq!(
            version_of(&before),
            from,
            "{name}: a plain save keeps the version"
        );
        let unknown_before = plaintext_unknown(&before);
        let s0 = snap_vault(&v);
        v.upgrade_format(&pw(FPW), 1_900_000_000_000).unwrap();
        let out = v.serialize();
        // 2026-12-19, format 5 (01 §1, §9 "Version 5"): `upgrade_format` moves a file to 5 with the same contract.
        if version_of(&out) != 5 {
            bad.push(format!("{name}: upgraded to {}", version_of(&out)));
        }
        if slot_kinds(&out) != vec!["password"] {
            bad.push(format!(
                "{name}: slots after upgrade {:?}",
                slot_kinds(&out)
            ));
        }
        match unlock_pw(&out, FPW) {
            Ok(u) if snap_vault(&u) == s0 => {}
            other => bad.push(format!(
                "{name}: upgraded file {:?}",
                other.map(|_| "content differs").err()
            )),
        }
        if let Err(e) = indep::try_open_file(&out, FPW) {
            bad.push(format!(
                "{name}: upgraded file fails the ledger's v4 binding: {e}"
            ));
        }
        let unknown_after = plaintext_unknown(&out);
        if from < 3 && !unknown_after.is_empty() {
            bad.push(format!(
                "{name}: plaintext unknown keys kept from v{from}: {unknown_after:?}"
            ));
        }
        if from == 3 {
            // the enclave slot is gone, so keys that sat on it go with it; every other key stays
            let want: Vec<&String> = unknown_before
                .iter()
                .filter(|k| !k.starts_with("slot"))
                .collect();
            let got: Vec<&String> = unknown_after
                .iter()
                .filter(|k| !k.starts_with("slot"))
                .collect();
            if want != got {
                bad.push(format!(
                    "{name}: 3→4 dropped keys: before {want:?}, after {got:?}"
                ));
            }
        }
        eprintln!("INFO {name}: unknown before {unknown_before:?} after {unknown_after:?}");
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §9 "Version 4": "A plain save keeps the file's version"; 01 §9 every fixture opens with the
/// current reader: v1..v4 fixtures, edited and saved, keep their version; the v4 fixtures open
/// with the ledger's independent v4 opener.
#[test]
fn v4g_plain_save_keeps_version_and_v4_fixtures_open() {
    for name in [
        "v1-basic.vault",
        "v2-basic.vault",
        "v3-basic.vault",
        "v4-basic.vault",
        "v4-meta.vault",
        "v4-epoch.vault",
    ] {
        let b = fixture(name);
        let mut v = unlock_pw(&b, FPW).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let dev = v.device_id();
        v.insert(
            Item::new("added", dev, 1_950_000_000_000),
            1_950_000_000_000,
        );
        let out = v.serialize();
        assert_eq!(
            version_of(&out),
            version_of(&b),
            "{name}: plain save keeps the version"
        );
        unlock_pw(&out, FPW).unwrap_or_else(|e| panic!("{name} re-saved: {e:?}"));
        if version_of(&b) == 4 {
            let o = indep::try_open_file(&b, FPW).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(o.items.len(), split(&b).body.len() - 1);
            indep::try_open_file(&out, FPW).unwrap_or_else(|e| panic!("{name} re-saved: {e}"));
        }
    }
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
    // 2026-11-30, security review of format 4, W1: a rotation below version 4 first moves the
    // vault to 4 (everything `upgrade_format` applies), then counts: version 4, epoch 1. (Was:
    // "a rotation there counts nothing and the key is not written", version kept.)
    let mut v3 = unlock_pw(&as_v3_file(&fresh(1).0), FPW).unwrap();
    v3.rotate_vault_key(&pw(FPW), 2_000).unwrap();
    let o3 = v3.serialize();
    // 2026-12-19, format 5 (01 §1, §9 "Version 5"): to the current version, 5.
    assert_eq!(version_of(&o3), 5, "W1: rotation below 4 upgrades");
    assert_eq!(
        (header_epoch(&o3), v3.key_epoch()),
        (Some(1), 1),
        "W1: the upgraded rotation counts 1"
    );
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
    let v3 = as_v3_file(&fresh(1).0);
    let f = w1129::reseal(&v3, FPW, |h| set(h, "key_epoch", i(5)));
    match unlock_pw(&f, FPW) {
        Ok(u) => {
            if u.key_epoch() != 0 {
                bad.push(format!("v3 key_epoch 5 read as {}", u.key_epoch()));
            }
            eprintln!(
                "INFO v3 file with key_epoch 5: opens, epoch 0; re-save carries the key: {:?}",
                header_epoch(&u.serialize())
            );
        }
        Err(e) => bad.push(format!("v3 file with an unread key_epoch key: {e:?}")),
    }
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
    for (label, f0) in [("v4", v.serialize()), ("v3", as_v3_file(&v))] {
        let ver = version_of(&f0);
        let mut a = unlock_pw(&f0, FPW).unwrap();
        let (mut b, fb) = if ver >= 4 {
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
        } else {
            let fb = older_build_rotation_v3(&f0, FPW, "revoked old", 5_000);
            assert_eq!(version_of(&fb), 3, "an older build's rotation keeps 3");
            (unlock_pw(&fb, "revoked old").unwrap(), fb)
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
        } else if !old_opens || new_opens {
            bad.push(format!(
                "{label} A <- B (last writer wins): old pw opens {old_opens}, new pw opens {new_opens}"
            ));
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
        if ver < 4 && (!old_b || new_b) {
            bad.push(format!(
                "{label} B <- A (last writer wins): old pw opens {old_b}, new pw opens {new_b}"
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// What an OLDER build's rotation of a version 3 file leaves (01 §3 rotation: new random vault
/// key, items re-sealed, the password slot re-wrapped under the new password with a fresh salt;
/// 03 §5 header stamped `stamp_ms`; no `key_epoch`, version kept), written by the ledger's own
/// writer.
fn older_build_rotation_v3(f0: &[u8], old_pw: &str, new_pw: &str, stamp_ms: u64) -> Vec<u8> {
    use rand::RngCore;
    assert_eq!(version_of(f0), 3);
    let raw = split(f0);
    let o = indep::open_file(f0, old_pw);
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
    let mut key = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut key);
    let mut salt = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    let mut dev = vec![0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut dev);
    let mut h = raw.header.clone();
    set(get_mut(&mut h, "kdf").unwrap(), "salt", Value::Bytes(salt));
    set(&mut h, "slots_modified_at", i(stamp_ms));
    set(&mut h, "slots_device_id", Value::Bytes(dev));
    w1127::rewrap_password_slots(&mut h, &key, 3, new_pw);
    w1127::seal_file(3, &canon(h), &key, &recs, &[])
}

/// 01 §3: "`local_state_tag = HKDF-SHA256(ikm=vault_key, salt=vault_id,
/// info="vault/local-state/v1")` ... 32 bytes; never written to the vault file"; "changes when
/// the vault key is rotated"; "derived the same way for every version"; it tells this vault from
/// "a different file carrying the same plaintext `vault_id`". Equal to the ledger's own HKDF;
/// stable across save/reload and a password change; changes on rotation; equal for the v3 copy of
/// the same key; different for a ledger-made file with the same vault id and another key.
#[test]
fn v4k_local_state_tag() {
    use rand::RngCore;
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
    assert_eq!(
        unlock_pw(&as_v3_file(&v), FPW).unwrap().local_state_tag(),
        tag,
        "same key at v3"
    );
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
    // another key, same vault id
    let raw = split(&b);
    let mut other_key = vec![0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut other_key);
    let mut h = raw.header.clone();
    w1127::rewrap_password_slots(&mut h, &other_key, 4, FPW);
    let f = w1127::seal_file(4, &h, &other_key, &[], &[]);
    let u = unlock_pw(&f, FPW).expect("ledger-made file with the same vault id opens");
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

#[derive(Clone, Copy, Debug)]
enum Entry {
    Rotate,
    ChangeAndRotate,
    ReplaceRefsAndRotate,
}

/// Runs one rotation entry point (02) from `FPW`; returns the password the rotated vault has.
fn rotate_by(v: &mut UnlockedVault, e: Entry, now: u64) -> Result<&'static str, VaultError> {
    match e {
        Entry::Rotate => v.rotate_vault_key(&pw(FPW), now).map(|_| FPW),
        Entry::ChangeAndRotate => v
            .change_password_and_rotate(&pw(FPW), &pw("rotated pw"), KdfParams::for_tests(), now)
            .map(|_| "rotated pw"),
        Entry::ReplaceRefsAndRotate => v
            .replace_attachment_refs_and_rotate(
                &[],
                &pw(FPW),
                Some(&pw("rotated pw")),
                Some(KdfParams::for_tests()),
                now,
            )
            .map(|_| "rotated pw"),
    }
}

const ENTRIES: [Entry; 3] = [
    Entry::Rotate,
    Entry::ChangeAndRotate,
    Entry::ReplaceRefsAndRotate,
];

/// 2026-11-30, security review of format 4, W1 (coordinator's spec sentence (1)): "A rotation of
/// a vault BELOW format version 4 (`rotate_vault_key`, `change_password_and_rotate`,
/// `replace_attachment_refs_and_rotate`) first moves the vault to version 4 with everything
/// `upgrade_format` applies ..., then counts the rotation ...: the result is version 4 at
/// `key_epoch` 1"; 03 §5 "Key epoch": a header from before a rotation loses whatever its stamp.
/// v1, v2 and v3 fixtures (with an enclave slot) rotated by B at 5 s through each entry point;
/// a stale copy A of the same file upgraded at 9 s and given another password at 9.5 s. Both merge
/// orders: version 4, epoch 1, the rotating side's password opens, the stale password (and, when
/// the rotation changed it, the old one) does not, on both devices.
#[test]
fn v4l_rotation_below_4_upgrades_and_beats_a_stale_copy() {
    let mut bad = vec![];
    for name in ["v1-stamped.vault", "v2-basic.vault", "v3-basic.vault"] {
        let src = fixture(name);
        for e in ENTRIES {
            let label = format!("{name} {e:?}");
            let mut b = unlock_pw(&src, FPW).unwrap();
            b.add_enclave_slot(&secrecy::SecretVec::new(vec![7u8; 32]), 4_000);
            let pb = rotate_by(&mut b, e, 5_000).unwrap();
            let fb = b.serialize();
            // 2026-12-19, format 5 (01 §1, §9 "Version 5"): the rotation below 4 moves the vault to the current version, 5.
            if (version_of(&fb), header_epoch(&fb), b.key_epoch()) != (5, Some(1), 1) {
                bad.push(format!(
                    "{label}: rotated file version {} epoch {:?}/{}",
                    version_of(&fb),
                    header_epoch(&fb),
                    b.key_epoch()
                ));
            }
            if slot_kinds(&fb) != vec!["password"] {
                bad.push(format!("{label}: slots {:?}", slot_kinds(&fb)));
            }
            if let Err(e) = indep::try_open_file(&fb, pb) {
                bad.push(format!("{label}: ledger's v4 binding: {e}"));
            }
            let mut a = unlock_pw(&src, FPW).unwrap();
            a.upgrade_format(&pw(FPW), 9_000).unwrap();
            a.change_password(&pw(FPW), &pw("stale pw"), KdfParams::for_tests(), 9_500)
                .unwrap();
            let fa = a.serialize();
            a.merge_from(&unlock_pw(&fb, pb).unwrap()).unwrap();
            b.merge_from(&unlock_pw(&fa, "stale pw").unwrap()).unwrap();
            for (side, out) in [("A <- B", a.serialize()), ("B <- A", b.serialize())] {
                let ok_pb = unlock_pw(&out, pb).is_ok();
                let ok_stale = unlock_pw(&out, "stale pw").is_ok();
                let ok_old = unlock_pw(&out, FPW).is_ok();
                // 2026-12-19, format 5 (01 §1, §9 "Version 5"): the rotation below 4 lands on 5, as the stale upgrade does.
                if version_of(&out) != 5
                    || header_epoch(&out) != Some(1)
                    || !ok_pb
                    || ok_stale
                    || (pb != FPW && ok_old)
                {
                    bad.push(format!(
                        "{label} {side}: version {} epoch {:?}; rotated pw opens {ok_pb}, stale {ok_stale}, old {ok_old}",
                        version_of(&out),
                        header_epoch(&out)
                    ));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 2026-11-30, security review of format 4, W1 (1): "as one all-or-nothing step: the result is
/// version 4 at `key_epoch` 1, or nothing changed"; "from 3 a header key named `key_epoch`
/// dropped". Failed rotations of a v2 and a v3 vault with an enclave slot (wrong password, stale
/// salt, a refused argument combination) leave the version, header and epoch as they were; a
/// v3 file carrying an unread `key_epoch: 5` rotates to epoch 1, not 6.
#[test]
fn v4m_failed_rotation_below_4_changes_nothing() {
    let mut bad = vec![];
    for name in ["v2-basic.vault", "v3-basic.vault"] {
        let mut v = unlock_pw(&fixture(name), FPW).unwrap();
        v.add_enclave_slot(&secrecy::SecretVec::new(vec![7u8; 32]), 4_000);
        let before = v.serialize();
        let stale = LockedVault::parse(&before).unwrap().kdf_params().clone();
        let tries: Vec<(&str, Result<(), VaultError>)> = vec![
            ("wrong password", v.rotate_vault_key(&pw("nope"), 5_000)),
            (
                "stale salt",
                v.change_password_and_rotate(&pw(FPW), &pw("n"), stale, 5_000),
            ),
            (
                "new password without kdf",
                v.replace_attachment_refs_and_rotate(&[], &pw(FPW), Some(&pw("n")), None, 5_000),
            ),
        ];
        let after = v.serialize();
        for (label, r) in &tries {
            if r.is_ok() {
                bad.push(format!("{name} {label}: rotation succeeded"));
            }
        }
        if version_of(&after) != version_of(&before)
            || split(&after).header != split(&before).header
            || v.key_epoch() != 0
        {
            bad.push(format!(
                "{name}: failed rotations changed the vault: version {} -> {}, epoch {}",
                version_of(&before),
                version_of(&after),
                v.key_epoch()
            ));
        }
    }
    let v3 = w1129::reseal(&fixture("v3-basic.vault"), FPW, |h| {
        set(h, "key_epoch", i(5))
    });
    let mut u = unlock_pw(&v3, FPW).unwrap();
    u.rotate_vault_key(&pw(FPW), 5_000).unwrap();
    let out = u.serialize();
    // 2026-12-19, format 5 (01 §1, §9 "Version 5"): version 5.
    if (version_of(&out), header_epoch(&out), u.key_epoch()) != (5, Some(1), 1) {
        bad.push(format!(
            "v3 with key_epoch 5 rotated: version {} epoch {:?}/{}",
            version_of(&out),
            header_epoch(&out),
            u.key_epoch()
        ));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 2026-11-30, security review of format 4, W1, stated residual (3): "a rotation performed by an
/// OLDER build at version 3 (so the rotated vault is at epoch 0 when it later upgrades) still loses
/// the header merge to a stale pre-rotation copy that is upgraded with a later stamp; the remedy is
/// to rotate once more when every device is on version 4". Pinned as residual: B's older-build
/// rotation (ledger-made, v3, new password, 5 s) upgraded at 6 s; the stale copy A upgraded at 9 s
/// wins the merge in both orders and the revoked password opens the result. Remedy: B rotates
/// again at version 4 (epoch 1) and then wins against the same stale copy in both orders.
///
/// 2026-12-21, format 5 package 6 (owner rule, 01 §9: `upgrade_format` stamps the header at
/// `stamp + 1` whatever the clock): turned round. CLOSED half: a stale copy that merely
/// upgrades later (9 s) no longer wins; B's rotated header wins in both orders and the revoked
/// password opens neither result. NARROWED half (still pinned): a stale copy that makes a REAL
/// slot change after the rotation (enrols an enclave slot at 9 s) still wins in both orders,
/// and the revoked password opens the result. Remedy unchanged: B rotates at version 4
/// (epoch 1) and then wins against that enrolling stale copy in both orders.
#[test]
fn v4n_residual_older_build_rotation_at_v3() {
    let (v, _) = fresh(1);
    let f0 = as_v3_file(&v);
    let fb = older_build_rotation_v3(&f0, FPW, "revoked old", 5_000);
    let mut b = unlock_pw(&fb, "revoked old").unwrap();
    b.upgrade_format(&pw("revoked old"), 6_000).unwrap();
    assert_eq!(
        b.key_epoch(),
        0,
        "an older build's rotation counted nothing"
    );
    let stale_with = |enrols: bool| {
        let mut a = unlock_pw(&f0, FPW).unwrap();
        a.upgrade_format(&pw(FPW), 9_000).unwrap();
        if enrols {
            a.add_enclave_slot(&secrecy::SecretVec::new(vec![9u8; 32]), 9_000);
        }
        a
    };
    let stale = || stale_with(true);
    let mut bad = vec![];
    let check = |bad: &mut Vec<String>, label: &str, out: &[u8], want_revoked_opens: bool| {
        let revoked = unlock_pw(out, FPW).is_ok();
        let current = unlock_pw(out, "revoked old").is_ok();
        if revoked != want_revoked_opens || current == want_revoked_opens {
            bad.push(format!(
                "{label}: revoked pw opens {revoked}, current pw opens {current} (want revoked {want_revoked_opens})"
            ));
        }
    };
    // closed: a bare later upgrade of the stale copy loses (its header is at f0's stamp + 1)
    let fb4 = b.serialize();
    let mut a = stale_with(false);
    let fa = a.serialize();
    a.merge_from(&unlock_pw(&fb4, "revoked old").unwrap())
        .unwrap();
    check(&mut bad, "closed A <- B", &a.serialize(), false);
    let mut b1 = unlock_pw(&fb4, "revoked old").unwrap();
    b1.merge_from(&unlock_pw(&fa, FPW).unwrap()).unwrap();
    check(&mut bad, "closed B <- A", &b1.serialize(), false);
    // narrowed residual: a real slot change on the stale copy after the rotation wins (both
    // epochs 0, last writer)
    let mut a = stale();
    let fa = a.serialize();
    let fb4 = b.serialize();
    a.merge_from(&unlock_pw(&fb4, "revoked old").unwrap())
        .unwrap();
    check(&mut bad, "residual A <- B", &a.serialize(), true);
    let mut b1 = unlock_pw(&fb4, "revoked old").unwrap();
    b1.merge_from(&unlock_pw(&fa, FPW).unwrap()).unwrap();
    check(&mut bad, "residual B <- A", &b1.serialize(), true);
    // remedy: rotate once more at version 4
    b.rotate_vault_key(&pw("revoked old"), 10_000).unwrap();
    assert_eq!(b.key_epoch(), 1);
    let fb5 = b.serialize();
    let mut a = stale();
    let fa = a.serialize();
    a.merge_from(&unlock_pw(&fb5, "revoked old").unwrap())
        .unwrap();
    check(&mut bad, "remedy A <- B", &a.serialize(), false);
    b.merge_from(&unlock_pw(&fa, FPW).unwrap()).unwrap();
    check(&mut bad, "remedy B <- A", &b.serialize(), false);
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
