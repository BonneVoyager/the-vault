//! Security review 2026-11-28 ledger package (2026-11-29): rules this wave added to 01 §1, §2,
//! §7 and §9, checked from the spec text with this ledger's own CBOR writer (`w1129::enc_raw`
//! spells map entries exactly as given, so duplicate and hostile spellings reach every map,
//! plaintext and decrypted).
use spec_checks::w1129::{enc_raw, join_raw, raw_entry, seal_raw_items};
use spec_checks::*;
use uuid::Uuid;
use vault_core::*;

const FPW: &str = FIXTURE_PW;

fn unlock_pw(b: &[u8]) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(b).and_then(|l| l.unlock(&pw(FPW)))
}
fn kind(r: &Result<UnlockedVault, VaultError>) -> String {
    match r {
        Ok(_) => "Ok".into(),
        Err(VaultError::Malformed(m)) => format!("Malformed({m})"),
        Err(e) => format!("{e:?}"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Site {
    Header,
    Kdf,
    Slot,
    ItemRecord,
    ManifestRecord,
    ItemPlain,
    Field,
}
const SITES: [Site; 7] = [
    Site::Header,
    Site::Kdf,
    Site::Slot,
    Site::ItemRecord,
    Site::ManifestRecord,
    Site::ItemPlain,
    Site::Field,
];

fn push_entry(m: &mut Value, e: (Value, Value)) {
    if let Value::Map(v) = m {
        v.push(e);
    }
}

/// A file of `version` (1: the unstamped v1-empty base; 3: a fresh core-made vault) with one
/// item, where the map at `site` carries `raw` (spelling `pairs` entries) appended after its
/// canonical entries. `equiv` is what the raw entries parse to, used only where a digest covers
/// the map (the v3 header), so that an accepted spelling is not reported as tampering.
fn build(version: u16, site: Site, raw: &[u8], pairs: usize, equiv: &[(Value, Value)]) -> Vec<u8> {
    let (v, h, key) = empty_base(version);
    let mut h_digest = h.clone();
    if site == Site::Header {
        for e in equiv {
            push_entry(&mut h_digest, e.clone());
        }
    }
    let fid = (version >= 2).then_some([2u8; 16]);
    let mut plain = canon(item_plain(
        "T",
        [1; 16],
        vec![field_v(fid, "f", "text", "v", 1_000)],
    ));
    match site {
        Site::ItemPlain => push_entry(&mut plain, raw_entry(pairs, raw)),
        Site::Field => {
            if let Some(Value::Array(fs)) = get_mut(&mut plain, "fields") {
                push_entry(&mut fs[0], raw_entry(pairs, raw));
            }
        }
        _ => {}
    }
    let file = seal_raw_items(v, &h_digest, &key, &[([7; 16], 1_000, enc_raw(&plain))]);
    let r = split(&file);
    let mut hc = canon(h);
    match site {
        Site::Header => push_entry(&mut hc, raw_entry(pairs, raw)),
        Site::Kdf => push_entry(get_mut(&mut hc, "kdf").unwrap(), raw_entry(pairs, raw)),
        Site::Slot => {
            if let Some(Value::Array(s)) = get_mut(&mut hc, "slots") {
                push_entry(&mut s[0], raw_entry(pairs, raw));
            }
        }
        _ => {}
    }
    let header_bytes = if matches!(site, Site::Header | Site::Kdf | Site::Slot) {
        enc_raw(&hc)
    } else {
        r.header_bytes.clone()
    };
    let n = r.body.len();
    let records: Vec<Vec<u8>> = r
        .body
        .iter()
        .enumerate()
        .map(|(k, rec)| {
            let mut rec = rec.clone();
            if (site == Site::ItemRecord && k == 0) || (site == Site::ManifestRecord && k == n - 1)
            {
                push_entry(&mut rec, raw_entry(pairs, raw));
            }
            enc_raw(&rec)
        })
        .collect();
    join_raw(v, &header_bytes, &records)
}

/// Text key `k` with a minimal and a non-minimal length head.
fn text_key(k: &str, minimal: bool) -> Vec<u8> {
    let mut out = if minimal {
        vec![0x60 | k.len() as u8]
    } else {
        vec![0x78, k.len() as u8]
    };
    out.extend_from_slice(k.as_bytes());
    out
}

/// 01 §1: "Two map keys are the same key when their canonical encodings are equal, and such a pair
/// is `Malformed` in every map that keeps unknown keys, in every version" (security review
/// 2026-11-28 L-26); 01 §7 "a duplicate key inside a decrypted map is reported without the key".
/// The key `x_dupkey` is written once with a minimal and once with a non-minimal length head, in
/// the header, kdf map, a password slot, an item record, the manifest record, an ItemPlain and a
/// field map, in versions 1 and 3. Control: the non-minimal spelling alone (no duplicate) is
/// accepted at every version 1 site and in the version 3 header.
#[test]
fn pv01_canonical_duplicate_keys_are_malformed() {
    let mut dup = text_key("x_dupkey", true);
    dup.push(0x01);
    dup.extend(text_key("x_dupkey", false));
    dup.push(0x02);
    let mut single = text_key("x_dupkey", false);
    single.push(0x01);
    let equiv = [(t("x_dupkey"), i(1))];
    let mut bad = vec![];
    // 2026-11-30, format 4 (01 §1 "in every version"): version 4 added beside 1 and 3.
    for version in [1u16, 3, 4] {
        for site in SITES {
            let r = unlock_pw(&build(version, site, &dup, 2, &equiv));
            match &r {
                Err(VaultError::Malformed(m)) => {
                    if matches!(site, Site::ItemPlain | Site::Field) && m.contains("x_dupkey") {
                        bad.push(format!(
                            "v{version} {site:?}: decrypted duplicate names the key: {m}"
                        ));
                    }
                }
                _ => bad.push(format!("v{version} {site:?} duplicate: {}", kind(&r))),
            }
            if version == 1 || site == Site::Header {
                let f = build(version, site, &single, 1, &equiv);
                let r = unlock_pw(&f);
                match &r {
                    Ok(u) => {
                        if let Err(e) = unlock_pw(&u.serialize()) {
                            bad.push(format!(
                                "v{version} {site:?} control: written file does not re-open: {e:?}"
                            ));
                        }
                    }
                    Err(_) => bad.push(format!(
                        "v{version} {site:?} control (non-minimal spelling alone): {}",
                        kind(&r)
                    )),
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §1: "An unknown key or value a reader preserves must also read back, after the writer emits
/// it, as something the writer emits identically; a map holding one that does not (for example a
/// bignum tag over an indefinite-length byte string, which re-reads as a plain integer) is
/// `Malformed` at parse, in every map, plaintext or decrypted, and every version, and the message
/// names no entry. An accepted file therefore always re-parses after this build writes it."
/// Every site at versions 1 and 3 with `x_bignum: 2(_ h'01')`; then an accepted non-minimal
/// spelling (`z: 0x18 0x05`) in the v3 header and a v3 ItemPlain, written and re-read.
#[test]
fn pv02_write_and_reread_rule() {
    let mut bn = text_key("x_bignum", true);
    bn.extend_from_slice(&[0xC2, 0x5F, 0x41, 0x01, 0xFF]);
    let mut bad = vec![];
    // 2026-11-30, format 4 (01 §1 "in every version"): version 4 added beside 1 and 3.
    for version in [1u16, 3, 4] {
        for site in SITES {
            let f = build(version, site, &bn, 1, &[]);
            let parsed = LockedVault::parse(&f);
            let r = parsed.and_then(|l| l.unlock(&pw(FPW)));
            match &r {
                Err(VaultError::Malformed(m)) => {
                    if m.contains("x_bignum") {
                        bad.push(format!("v{version} {site:?}: message names the entry: {m}"));
                    }
                    if !matches!(site, Site::ItemPlain | Site::Field)
                        && LockedVault::parse(&f).is_ok()
                    {
                        bad.push(format!(
                            "v{version} {site:?}: plaintext map accepted by parse, refused later"
                        ));
                    }
                }
                _ => bad.push(format!("v{version} {site:?} bignum: {}", kind(&r))),
            }
        }
    }
    // the accepted side: a non-minimal integer re-reads as 5 and is written as 5
    let mut nm = text_key("z", false);
    nm.extend_from_slice(&[0x18, 0x05]);
    for site in [Site::Header, Site::ItemPlain] {
        let f = build(3, site, &nm, 1, &[(t("z"), i(5))]);
        match unlock_pw(&f) {
            Ok(u) => {
                let out = u.serialize();
                match unlock_pw(&out) {
                    Ok(_) => {
                        let kept = if site == Site::Header {
                            get(&split(&out).header, "z").cloned()
                        } else {
                            indep::open_file(&out, FPW)
                                .items
                                .first()
                                .and_then(|(_, _, p)| get(p, "z").cloned())
                        };
                        if kept != Some(i(5)) {
                            bad.push(format!("v3 {site:?}: accepted key not kept as 5: {kept:?}"));
                        }
                    }
                    Err(e) => {
                        bad.push(format!("v3 {site:?}: written file does not re-open: {e:?}"))
                    }
                }
            }
            Err(e) => bad.push(format!("v3 {site:?}: non-minimal integer refused: {e:?}")),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn x_keys_anywhere(b: &[u8]) -> Vec<String> {
    let r = split(b);
    let mut out = vec![];
    let mut look = |label: &str, v: &Value| {
        for k in w1129::keys(v) {
            if k.starts_with("x_") {
                out.push(format!("{label}.{k}"));
            }
        }
    };
    look("header", &r.header);
    look("kdf", get(&r.header, "kdf").unwrap());
    for s in get(&r.header, "slots").unwrap().as_array().unwrap() {
        look("slot", s);
    }
    for rec in &r.body {
        look("record", rec);
    }
    out
}

/// 01 §9 (security review 2026-11-28 L-26, L-27): "an unlock of a file below version 3, on any
/// path (`unlock`, `unlock_with_kek`, `unlock_with_key`), returns a vault without that file's
/// plaintext unknown keys (header top level, `kdf` map, slots of a known kind, item records,
/// manifest record) ... unknown keys inside the encrypted ItemPlain, known keys and everything in
/// a version 3 file are kept." `v1-forward.vault` on the password and key paths, a stamped v1
/// file with an enclave slot and planted header keys on the kek path, and `v3-meta.vault` on the
/// password and key paths.
#[test]
fn pv03_prev3_plaintext_unknown_keys_dropped_at_unlock() {
    let mut bad = vec![];
    let fwd = fixture("v1-forward.vault");
    assert!(!x_keys_anywhere(&fwd).is_empty());
    let by_pw = unlock_pw(&fwd).unwrap();
    let handle = by_pw.export_vault_key();
    let by_key = LockedVault::parse(&fwd)
        .unwrap()
        .unlock_with_key(&handle, by_pw.device_id())
        .unwrap();
    for (label, u) in [("password", &by_pw), ("key", &by_key)] {
        let out = u.serialize();
        let left = x_keys_anywhere(&out);
        if !left.is_empty() {
            bad.push(format!(
                "v1 {label} path kept plaintext unknown keys: {left:?}"
            ));
        }
        let o = indep::open_file(&out, FPW);
        if !o.items.iter().any(|(_, _, p)| w1129::has_x_key(p)) {
            bad.push(format!("v1 {label} path: ItemPlain unknown key lost"));
        }
    }
    // kek path: stamped v1 with an enclave slot, planted keys in header, kdf and every slot
    let mut u = unlock_pw(&fwd).unwrap();
    let kek = secrecy::SecretVec::new(vec![9u8; 32]);
    let sid = u.add_enclave_slot(&kek, 1_800_000_000_000);
    let base = u.serialize();
    assert_eq!(version_of(&base), 1);
    let planted = w1129::reseal(&base, FPW, |h| {
        set(h, "x_top", t("planted"));
        set(get_mut(h, "kdf").unwrap(), "x_kdf", i(1));
        if let Some(Value::Array(s)) = get_mut(h, "slots") {
            for slot in s.iter_mut() {
                set(slot, "x_slot", i(2));
            }
        }
    });
    assert_eq!(x_keys_anywhere(&planted).len(), 4, "planted file");
    match LockedVault::parse(&planted).and_then(|l| l.unlock_with_kek(sid, &kek)) {
        Ok(v) => {
            let left = x_keys_anywhere(&v.serialize());
            if !left.is_empty() {
                bad.push(format!("v1 kek path kept plaintext unknown keys: {left:?}"));
            }
        }
        Err(e) => bad.push(format!("v1 kek path: {e:?}")),
    }
    // version 3: everything kept on both paths
    let meta = fixture("v3-meta.vault");
    let want = x_keys_anywhere(&meta);
    assert!(
        want.len() >= 4,
        "v3-meta carries plaintext unknown keys: {want:?}"
    );
    let by_pw = unlock_pw(&meta).unwrap();
    let by_key = LockedVault::parse(&meta)
        .unwrap()
        .unlock_with_key(&by_pw.export_vault_key(), by_pw.device_id())
        .unwrap();
    for (label, u) in [("password", &by_pw), ("key", &by_key)] {
        let got = x_keys_anywhere(&u.serialize());
        if got != want {
            bad.push(format!("v3 {label} path: {got:?}, want {want:?}"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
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

/// 01 §2 exception (security review 2026-11-28, follow-up to L-26/L-27): "an unlock of a file
/// below version 3 whose header carries no `slots_modified_at` drops its opaque slots from the
/// unlocked vault ...; under a stamped header, and in a version 3 file, they stay verbatim and in
/// position. If no usable slot would remain (only reachable through `unlock_with_key`), nothing is
/// removed. `NoUsableSlot` is still decided from the file as it is on disk."
#[test]
fn pv04_opaque_slots_unstamped_dropped_stamped_kept() {
    let mut bad = vec![];
    let opaque = w1129::opaque_slot(0x42);
    let empty = fixture("v1-empty.vault");
    let handle_src = unlock_pw(&empty).unwrap();
    let handle = handle_src.export_vault_key();
    let dev = Uuid::new_v4();
    let with_key = |b: &[u8]| {
        LockedVault::parse(b)
            .unwrap()
            .unlock_with_key(&handle, dev)
            .map(|u| u.serialize())
    };
    // unstamped: dropped on both paths
    let ru = split(&empty);
    let mut h = ru.header.clone();
    w1129::insert_slot(&mut h, 1, opaque.clone());
    let f = join(ru.version, &h, &ru.body);
    let by_pw = unlock_pw(&f).map(|u| u.serialize());
    for (label, out) in [("password", by_pw), ("key", with_key(&f))] {
        match out {
            Ok(o) if slot_kinds(&o) == ["password"] => {}
            Ok(o) => bad.push(format!("unstamped v1 {label}: slots {:?}", slot_kinds(&o))),
            Err(e) => bad.push(format!("unstamped v1 {label}: {e:?}")),
        }
    }
    // stamped v1 and v3: kept in position on both paths
    let v3 = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), Uuid::new_v4());
    for (label, base) in [
        ("stamped v1", fixture("v1-stamped.vault")),
        ("v3", v3.serialize()),
    ] {
        let f = w1129::reseal(&base, FPW, |h| w1129::insert_slot(h, 0, opaque.clone()));
        let by_pw = unlock_pw(&f).map(|u| u.serialize());
        let base_handle = if label == "v3" {
            v3.export_vault_key()
        } else {
            unlock_pw(&base).unwrap().export_vault_key()
        };
        let by_key = LockedVault::parse(&f)
            .unwrap()
            .unlock_with_key(&base_handle, dev)
            .map(|u| u.serialize());
        for (path, out) in [("password", by_pw), ("key", by_key)] {
            match out {
                Ok(o)
                    if get(&split(&o).header, "slots").unwrap().as_array().unwrap()[0]
                        == opaque => {}
                Ok(o) => bad.push(format!("{label} {path}: slots {:?}", slot_kinds(&o))),
                Err(e) => bad.push(format!("{label} {path}: {e:?}")),
            }
        }
    }
    // only an opaque slot left, unstamped: NoUsableSlot by password; the key path removes nothing
    let mut h = ru.header.clone();
    set(&mut h, "slots", Value::Array(vec![opaque.clone()]));
    let f = join(ru.version, &h, &ru.body);
    let r = unlock_pw(&f);
    if !matches!(r, Err(VaultError::NoUsableSlot)) {
        bad.push(format!("only an opaque slot, password: {}", kind(&r)));
    }
    match with_key(&f) {
        Ok(o) if slot_kinds(&o) == ["hwkey"] => {}
        Ok(o) => bad.push(format!(
            "only an opaque slot, key path: slots {:?} (nothing may be removed)",
            slot_kinds(&o)
        )),
        Err(e) => bad.push(format!("only an opaque slot, key path: {e:?}")),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §7: "A `Malformed` text quotes at most 64 characters of a value read from the file,
/// debug-escaped and followed by `…`" (security review 2026-11-28 I-17). Long hostile values in
/// plaintext places a parser names (record type, kdf alg, slot kind, vault id, a key) and in the
/// decrypted ItemPlain: no run of more than 64 of the planted characters reaches the text, a
/// quoted 64-run is followed by `…`, and the text stays short.
#[test]
fn pv05_malformed_text_quotes_at_most_64_characters() {
    let long = "A".repeat(5_000);
    let (v, h, key) = empty_base(3);
    let plain = canon(item_plain(
        "T",
        [1; 16],
        vec![field_v(Some([2; 16]), "f", "text", "v", 1_000)],
    ));
    let good = seal_raw_items(v, &h, &key, &[([7; 16], 1_000, enc_raw(&plain))]);
    let raw = split(&good);
    let mut cases: Vec<(String, Vec<u8>)> = vec![];
    // record type
    let mut body = raw.body.clone();
    set(&mut body[0], "t", Value::Text(long.clone()));
    cases.push(("record t".into(), join(raw.version, &raw.header, &body)));
    // kdf alg, slot kind (both slots unknown), vault id as text
    for (label, f) in [
        (
            "kdf alg",
            Box::new(|h: &mut Value| {
                set(
                    get_mut(h, "kdf").unwrap(),
                    "alg",
                    Value::Text("A".repeat(5_000)),
                )
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "vault_id text",
            Box::new(|h: &mut Value| set(h, "vault_id", Value::Text("A".repeat(5_000)))),
        ),
        (
            "created_at text",
            Box::new(|h: &mut Value| set(h, "created_at", Value::Text("A".repeat(5_000)))),
        ),
    ] {
        let mut hh = raw.header.clone();
        f(&mut hh);
        cases.push((label.into(), join(raw.version, &hh, &raw.body)));
    }
    // a long text key duplicated in the header (plaintext) and in the ItemPlain (decrypted)
    let k = "A".repeat(3_000);
    let mut dup = vec![0x79];
    dup.extend_from_slice(&(k.len() as u16).to_be_bytes());
    dup.extend_from_slice(k.as_bytes());
    dup.push(0x01);
    dup.push(0x7a);
    dup.extend_from_slice(&(k.len() as u32).to_be_bytes());
    dup.extend_from_slice(k.as_bytes());
    dup.push(0x02);
    cases.push((
        "header duplicate long key".into(),
        build(3, Site::Header, &dup, 2, &[]),
    ));
    cases.push((
        "ItemPlain duplicate long key".into(),
        build(3, Site::ItemPlain, &dup, 2, &[]),
    ));
    // ItemPlain title as a long byte string where text is expected
    let mut p2 = plain.clone();
    set(&mut p2, "title", Value::Integer(7.into()));
    set(&mut p2, "kind", Value::Text(long.clone()));
    let mut fields = get(&p2, "fields").unwrap().clone();
    if let Value::Array(fs) = &mut fields {
        set(&mut fs[0], "value", Value::Bytes(vec![b'A'; 5_000]));
    }
    set(&mut p2, "fields", fields);
    cases.push((
        "ItemPlain wrong types".into(),
        seal_raw_items(v, &h, &key, &[([7; 16], 1_000, enc_raw(&canon(p2)))]),
    ));
    let mut bad = vec![];
    let mut seen = vec![];
    for (label, f) in &cases {
        let r = unlock_pw(f);
        if let Err(VaultError::Malformed(m)) = &r {
            let longest = m.split(|c| c != 'A').map(str::len).max().unwrap_or(0);
            seen.push(format!(
                "{label}: {} chars, longest A-run {longest}",
                m.chars().count()
            ));
            if longest > 64 {
                bad.push(format!("{label}: quotes {longest} characters"));
            }
            if longest >= 32 && !m.contains(&format!("{}…", "A".repeat(longest))) {
                bad.push(format!("{label}: a cut quote not followed by `…`: {m}"));
            }
            if m.chars().count() > 400 {
                bad.push(format!(
                    "{label}: Malformed text of {} characters",
                    m.chars().count()
                ));
            }
        } else {
            seen.push(format!(
                "{label}: {}",
                match &r {
                    Ok(_) => "Ok".to_string(),
                    Err(e) => format!("{:.200}", format!("{e:?}")),
                }
            ));
        }
    }
    eprintln!("INFO {}", seen.join("\nINFO "));
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
