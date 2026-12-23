//! Bug hunt 2026-11-30: corruption sweeps over version 4 files (every cut, every bit on the key
//! path, header bits on the password path, hostile KDF parameters), the `Malformed` text bound
//! (01 §7), record order and duplication, and the merge cases 01 §4 "What the manifest binds" says the
//! `record_hash` closes (bug hunt 2026-11-27 N7 three-device pair reuse, the `u64::MAX` saturation
//! case). Written from the spec text before reading the source. A passing check shows the behaviour
//! on these inputs only.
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
        Err(VaultError::Tampered(TamperKind::Item(_))) => "Tampered(Item)".into(),
        Err(VaultError::Malformed(_)) => "Malformed".into(),
        Err(VaultError::UnsupportedVersion(_)) => "UnsupportedVersion".into(),
        Err(e) => format!("{e:?}"),
    }
}
const ALLOWED: [&str; 8] = [
    "BadMagic",
    "Truncated",
    "Malformed",
    "UnsupportedVersion",
    "WrongPassword",
    "NoUsableSlot",
    "Tampered(Manifest)",
    "Tampered(Item)",
];
/// 01 §7: "A `Malformed` text quotes at most 64 characters of a value read from the file ...
/// followed by `…`". The whole message is bounded here at 400 characters.
fn long_malformed<T>(r: &Result<T, VaultError>) -> Option<usize> {
    match r {
        Err(VaultError::Malformed(m)) if m.chars().count() > 400 => Some(m.chars().count()),
        _ => None,
    }
}

fn files() -> Vec<(&'static str, Vec<u8>)> {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), dev);
    for k in 0..3u64 {
        let mut it = Item::new(format!("item {k}"), dev, 1_000 + k);
        it.fields.push(Field::new(
            "password",
            FieldKind::Password,
            pw("s3cret"),
            1_000 + k,
        ));
        v.insert(it, 1_000 + k);
    }
    v.rotate_vault_key(&pw(FPW), 2_000).unwrap();
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows `v4-meta.vault` and
    // `v4-epoch.vault` removed; the vault made here is at 5.
    vec![("fresh v4 (3 items, epoch 1)", v.serialize())]
}

/// 01 §1 / §7 on every strict prefix of three version 4 files: no panic, never Ok, only the
/// spec's error kinds (never the reserved `Tampered(Header)` / `ItemCount`), bounded `Malformed`
/// text; the key path is used once a prefix parses.
#[test]
fn sw01_every_cut_v4() {
    let mut bad = vec![];
    for (name, b) in files() {
        let me = unlock_pw(&b, FPW).unwrap();
        for cut in 0..b.len() {
            let f = b[..cut].to_vec();
            let r = std::panic::catch_unwind(|| match LockedVault::parse(&f) {
                Ok(l) => l
                    .unlock_with_key(&me.export_vault_key(), me.device_id())
                    .map(|_| ()),
                Err(e) => Err(e),
            });
            match r {
                Err(_) => bad.push(format!("{name} cut {cut}: panic")),
                Ok(r) => {
                    let k = kind(&r);
                    if !ALLOWED.contains(&k.as_str()) {
                        bad.push(format!("{name} cut {cut}: {k}"));
                    }
                    if let Some(n) = long_malformed(&r) {
                        bad.push(format!(
                            "{name} cut {cut}: Malformed text of {n} characters"
                        ));
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 02 guarantee 4 / 01 §4 v3 and v4 ("Every plaintext byte of a v3 file is thereby bound except
/// the encoding form and the record order"): every bit of three v4 files flipped, on the key path.
/// A flip may only open when the opened vault equals the original (content-neutral); anything else
/// is one of the spec's errors, with bounded `Malformed` text, and no panic.
#[test]
fn sw02_every_bit_key_path_v4() {
    let mut bad = vec![];
    let mut opened = 0;
    for (name, b) in files() {
        let me = unlock_pw(&b, FPW).unwrap();
        let want = snap_vault(&me);
        for pos in 0..b.len() {
            for bit in 0..8 {
                let mut f = b.clone();
                f[pos] ^= 1 << bit;
                // 2026-12-23 (removal of formats 1 to 4, package 7c; 01 §1 "Versions read"): a
                // flip in the version bytes names another label, refused at parse with it.
                if (4..6).contains(&pos) {
                    let label = u16::from_be_bytes([f[4], f[5]]);
                    let r = unlock_key(&f, &me);
                    if !matches!(&r, Err(VaultError::UnsupportedVersion(x)) if *x == label) {
                        bad.push(format!(
                            "{name} byte {pos} bit {bit}: label {label}: {}",
                            kind(&r)
                        ));
                    }
                    continue;
                }
                let r = std::panic::catch_unwind(|| unlock_key(&f, &me));
                match r {
                    Err(_) => bad.push(format!("{name} byte {pos} bit {bit}: panic")),
                    Ok(Ok(u)) => {
                        opened += 1;
                        if snap_vault(&u) != want {
                            bad.push(format!(
                                "{name} byte {pos} bit {bit}: opened with different content"
                            ));
                        }
                    }
                    Ok(r) => {
                        let k = kind(&r);
                        if !ALLOWED.contains(&k.as_str()) {
                            bad.push(format!("{name} byte {pos} bit {bit}: {k}"));
                        }
                        if let Some(n) = long_malformed(&r) {
                            bad.push(format!(
                                "{name} byte {pos} bit {bit}: Malformed text {n} chars"
                            ));
                        }
                    }
                }
            }
        }
    }
    eprintln!("INFO {opened} flips opened with equal content (content-neutral)");
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §4: "records are compared as a sorted set" (record order not digested): reversing the item
/// records of a v4 file opens with equal content. A duplicated item record (same bytes twice) is a
/// change of item count: `Tampered(Manifest)` or `Malformed`, never Ok.
#[test]
fn sw05_record_order_and_duplicates_v4() {
    let b = files().pop().unwrap().1;
    let me = unlock_pw(&b, FPW).unwrap();
    let raw = split(&b);
    let n = raw.body.len();
    let mut bad = vec![];
    let mut rev: Vec<Value> = raw.body[..n - 1].to_vec();
    rev.reverse();
    rev.push(raw.body[n - 1].clone());
    match unlock_key(&join(raw.version, &raw.header, &rev), &me) {
        Ok(u) if snap_vault(&u) == snap_vault(&me) => {}
        r => bad.push(format!("reversed records: {}", kind(&r))),
    }
    let mut dup: Vec<Value> = raw.body[..n - 1].to_vec();
    dup.push(raw.body[0].clone());
    dup.push(raw.body[n - 1].clone());
    let r = unlock_key(&join(raw.version, &raw.header, &dup), &me);
    if !matches!(kind(&r).as_str(), "Tampered(Manifest)" | "Malformed") {
        bad.push(format!("duplicated record: {}", kind(&r)));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn record_of(b: &[u8], id: Uuid) -> Value {
    split(b)
        .body
        .into_iter()
        .find(|r| get(r, "id").map(bytes_of).as_deref() == Some(id.as_bytes()))
        .unwrap()
}
fn splice(into: &[u8], rec: Value, id: Uuid) -> Vec<u8> {
    let raw = split(into);
    let body: Vec<Value> = raw
        .body
        .into_iter()
        .map(|r| {
            if get(&r, "id").map(bytes_of).as_deref() == Some(id.as_bytes()) {
                rec.clone()
            } else {
                r
            }
        })
        .collect();
    join(raw.version, &raw.header, &body)
}

/// 01 §4 "What the manifest binds": "This also closes the three-device pair reuse of bug hunt 2026-11-27 N7, the
/// same-millisecond case and the `u64::MAX` saturation case" ("a record can only be replaced by
/// itself"). (1) Three devices: A and C each edit the item at the same millisecond as B, A merges
/// B, C merges B: both end at the pair (id, max + 1) with different content; C's record spliced
/// into A's saved file. (2) `u64::MAX`: two devices edit at `u64::MAX`, A merges B (the restamp
/// saturates); A's pre-merge record spliced into A's merged file. Both: Tampered(Manifest) on the
/// password and key paths, no panic.
#[test]
fn sw06_pair_reuse_closed_by_record_hash() {
    let mut bad = vec![];
    let dev = Uuid::new_v4();
    let mut base = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), dev);
    let id = base.insert(Item::new("shared", dev, 1_000), 1_000);
    let f0 = base.serialize();
    let open_as = |d: u8| {
        let mut v = unlock_pw(&f0, FPW).unwrap();
        v.set_device_id(Uuid::from_bytes([d; 16]));
        v
    };
    let (mut a, mut b, mut c) = (open_as(1), open_as(2), open_as(3));
    a.update(id, 2_000, |it| it.title = "from A".into())
        .unwrap();
    b.update(id, 2_000, |it| it.favorite = true).unwrap();
    c.update(id, 2_000, |it| it.tags = vec!["from-c".into()])
        .unwrap();
    let fb = b.serialize();
    let tb = unlock_pw(&fb, FPW).unwrap();
    a.merge_from(&tb).unwrap();
    c.merge_from(&tb).unwrap();
    let fa = a.serialize();
    let fc = c.serialize();
    let (ma, mc) = (
        a.get(id).unwrap().modified_at,
        c.get(id).unwrap().modified_at,
    );
    eprintln!(
        "INFO three devices: A at {ma}, C at {mc} (same pair: {})",
        ma == mc
    );
    if ma == mc {
        let spliced = splice(&fa, record_of(&fc, id), id);
        for (path, r) in [
            ("password", unlock_pw(&spliced, FPW).map(|_| ())),
            ("key", unlock_key(&spliced, &a).map(|_| ())),
        ] {
            if kind(&r) != "Tampered(Manifest)" {
                bad.push(format!("N7 splice, {path} path: {}", kind(&r)));
            }
        }
    } else {
        bad.push(format!("could not build the N7 shape (A {ma}, C {mc})"));
    }
    // u64::MAX saturation
    let mut base = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), dev);
    let id = base.insert(Item::new("edge", dev, u64::MAX - 1), u64::MAX - 1);
    let f0 = base.serialize();
    let mut a = unlock_pw(&f0, FPW).unwrap();
    a.set_device_id(Uuid::from_bytes([1; 16]));
    let mut b = unlock_pw(&f0, FPW).unwrap();
    b.set_device_id(Uuid::from_bytes([2; 16]));
    a.update(id, u64::MAX, |it| it.title = "A at max".into())
        .unwrap();
    b.update(id, u64::MAX, |it| it.favorite = true).unwrap();
    let fa_before = a.serialize();
    let tb = unlock_pw(&b.serialize(), FPW).unwrap();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| a.merge_from(&tb)));
    match r {
        Err(_) => bad.push("merge at u64::MAX panicked".into()),
        Ok(Err(e)) => eprintln!("INFO merge at u64::MAX refused: {e:?}"),
        Ok(Ok(_)) => {
            let fa_after = a.serialize();
            let ma = a.get(id).unwrap().modified_at;
            eprintln!("INFO u64::MAX merge result stamp {ma}");
            if ma == u64::MAX {
                let spliced = splice(&fa_after, record_of(&fa_before, id), id);
                for (path, r) in [
                    ("password", unlock_pw(&spliced, FPW).map(|_| ())),
                    ("key", unlock_key(&spliced, &a).map(|_| ())),
                ] {
                    if kind(&r) != "Tampered(Manifest)" {
                        bad.push(format!("u64::MAX splice, {path} path: {}", kind(&r)));
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 2026-12-23 (removal of formats 1 to 4, package 4g): sw03 at 5, on `v5-meta.vault` (01 §9:
/// unknown keys at all eight sites). 01 §4 tamper map and 01 §2: bit 0 and bit 7 of every header
/// byte, password path: never Ok with different content, only spec errors, never
/// `Tampered(Header)`.
#[test]
fn sw03_header_bits_password_path_at_5() {
    let b = fixture("v5-meta.vault");
    assert_eq!(version_of(&b), 5);
    let me = unlock_pw(&b, FPW).unwrap();
    let want = snap_vault(&me);
    let hl = u32::from_be_bytes([b[6], b[7], b[8], b[9]]) as usize;
    let mut bad = vec![];
    let mut tally = std::collections::BTreeMap::<String, usize>::new();
    for pos in 0..10 + hl {
        for bit in [0, 7] {
            let mut f = b.clone();
            f[pos] ^= 1 << bit;
            let r = unlock_pw(&f, FPW);
            let k = kind(&r);
            *tally.entry(k.clone()).or_default() += 1;
            // 2026-12-23 (removal of formats 1 to 4, package 7c; 01 §1 "Versions read"): a flip in
            // the version bytes (bits 0 and 7 of byte 4 or 5) names another label, refused at
            // parse with that label.
            if (4..6).contains(&pos) {
                let label = u16::from_be_bytes([f[4], f[5]]);
                if !matches!(&r, Err(VaultError::UnsupportedVersion(x)) if *x == label) {
                    bad.push(format!("byte {pos} bit {bit}: label {label}: {k}"));
                }
                continue;
            }
            match &r {
                Ok(u) if snap_vault(u) != want => {
                    bad.push(format!("byte {pos} bit {bit}: opened with other content"))
                }
                Ok(_) => {}
                Err(_) if !ALLOWED.contains(&k.as_str()) => {
                    bad.push(format!("byte {pos} bit {bit}: {k}"))
                }
                _ => {}
            }
        }
    }
    eprintln!("INFO at 5: header flips on the password path: {tally:?}");
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 2026-12-23 (removal of formats 1 to 4, package 4g): sw04 at 5. 01 §2 KDF acceptance range in
/// a version 5 header (and `m_cost >= 8 × p_cost`, the algorithm name, a text value): `Malformed`
/// at parse, at once, with a bounded text; odd salt lengths reported and bounded in time.
#[test]
fn sw04_hostile_kdf_at_5() {
    let (_, h, key) = empty_base(5);
    let mut bad = vec![];
    let cases: Vec<(&str, &str, Value)> = vec![
        ("m_cost", "u32::MAX", i(u32::MAX as u64)),
        ("m_cost", "2^20 + 1", i((1 << 20) + 1)),
        ("m_cost", "0", i(0)),
        ("m_cost", "u64::MAX", i(u64::MAX)),
        ("t_cost", "17", i(17)),
        ("t_cost", "0", i(0)),
        ("p_cost", "65", i(65)),
        ("p_cost", "0", i(0)),
        ("p_cost", "64 with m 511", i(64)),
        ("alg", "argon2i", t("argon2i")),
        ("alg", "ARGON2ID", t("ARGON2ID")),
        ("m_cost", "text", t("65536")),
        ("salt", "31 bytes", Value::Bytes(vec![1; 31])),
        ("salt", "1 MiB", Value::Bytes(vec![1; 1 << 20])),
    ];
    for (k, label, val) in cases {
        let mut hh = h.clone();
        let kdf = get_mut(&mut hh, "kdf").unwrap();
        set(kdf, k, val);
        if label == "64 with m 511" {
            set(kdf, "m_cost", i(511));
        }
        let f = w1127::seal_file(5, &canon(hh), &key, &[], &[]);
        assert_eq!(version_of(&f), 5);
        let t0 = std::time::Instant::now();
        let r = LockedVault::parse(&f).and_then(|l| l.unlock(&pw(FPW)));
        let el = t0.elapsed();
        let kd = kind(&r);
        if label == "31 bytes" || label == "1 MiB" {
            eprintln!("INFO at 5: kdf {k} {label}: {kd} in {el:?}");
            if el.as_secs() >= 2 {
                bad.push(format!("kdf {k} {label}: {el:?}"));
            }
            continue;
        }
        if kd != "Malformed" || el.as_millis() > 500 {
            bad.push(format!(
                "kdf {k} = {label}: {kd} in {el:?} (want Malformed at once)"
            ));
        }
        if let Some(n) = long_malformed(&r) {
            bad.push(format!("kdf {k} = {label}: Malformed text {n} chars"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
