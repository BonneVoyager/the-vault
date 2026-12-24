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

/// A file of `version` (a fresh core-made vault; until 2026-12-23 also 1: the unstamped
/// `v1-empty` base, a fixture deleted that day) with one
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
    let mut field = field_v(fid, "f", "text", "v", 1_000);
    // 2026-12-23 (package 4g): at 5 a field carries its value id (01 §4 "`rev` required in
    // version 5"), so the raw entry is the only defect of a file at 5.
    if version >= 5 {
        set(
            &mut field,
            "rev",
            Value::Bytes(uuid::Uuid::new_v4().as_bytes().to_vec()),
        );
    }
    let mut plain = canon(item_plain("T", [1; 16], vec![field]));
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
    // 2026-12-23 (package 4g): and a row at 5.
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 1, 3 and 4 removed.
    for version in [5u16] {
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
    // 2026-12-23 (package 4g): and a row at 5.
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 1, 3 and 4 removed.
    for version in [5u16] {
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
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the accepted side at 3 removed; at 5:
    // `pv02_non_minimal_integer_written_and_reread_at_5`.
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
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the unstamped `v1-empty.vault` parts
    // (dropped on both paths; only an opaque slot left) and the `stamped v1` row removed; the row on
    // a vault created now (labelled "v3", at 5) stays.
    let dev = Uuid::new_v4();
    // stamped v1 and v3: kept in position on both paths
    let v3 = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), Uuid::new_v4());
    {
        let (label, base) = ("v3", v3.serialize());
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
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// 2026-12-23 (removal of formats 1 to 4, package 4g): the version 3 halves of pv02 and pv03 and
// the whole of pv05 ran on files at 3 only. The same sentences on files at 5.
// ---------------------------------------------------------------------------------------------

/// pv02 at 5, the accepted side: 01 §1 "An accepted file therefore always re-parses after this
/// build writes it": a non-minimal integer (`z: 0x18 0x05`) in the header and in an ItemPlain of
/// a file at 5 opens, and the written file re-opens with the key kept as 5.
#[test]
fn pv02_non_minimal_integer_written_and_reread_at_5() {
    let mut nm = text_key("z", false);
    nm.extend_from_slice(&[0x18, 0x05]);
    let mut bad = vec![];
    for site in [Site::Header, Site::ItemPlain] {
        let f = build(5, site, &nm, 1, &[(t("z"), i(5))]);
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
                            bad.push(format!("v5 {site:?}: accepted key not kept as 5: {kept:?}"));
                        }
                    }
                    Err(e) => {
                        bad.push(format!("v5 {site:?}: written file does not re-open: {e:?}"))
                    }
                }
            }
            Err(e) => bad.push(format!("v5 {site:?}: non-minimal integer refused: {e:?}")),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// pv03 at 5: 01 §9 "unknown keys inside the encrypted ItemPlain, known keys and everything in a
/// version 3 file are kept" (and in every later version), on any path (`unlock`,
/// `unlock_with_kek`, `unlock_with_key`). `v5-meta.vault` and `v5-from-v3-meta.vault` on the
/// password and key paths; a file at 5 with an enclave slot and planted keys in the header, the
/// kdf map and every slot, re-sealed under the key, on the kek path.
#[test]
fn pv03_plaintext_unknown_keys_kept_at_5() {
    let mut bad = vec![];
    for name in ["v5-meta.vault", "v5-from-v3-meta.vault"] {
        let meta = fixture(name);
        assert_eq!(split(&meta).version, 5);
        let want = x_keys_anywhere(&meta);
        assert!(
            want.len() >= 4,
            "{name} carries plaintext unknown keys: {want:?}"
        );
        let by_pw = unlock_pw(&meta).unwrap();
        let by_key = LockedVault::parse(&meta)
            .unwrap()
            .unlock_with_key(&by_pw.export_vault_key(), by_pw.device_id())
            .unwrap();
        for (label, u) in [("password", &by_pw), ("key", &by_key)] {
            let out = u.serialize();
            let got = x_keys_anywhere(&out);
            if got != want {
                bad.push(format!("{name} {label} path: {got:?}, want {want:?}"));
            }
            let o = indep::open_file(&out, FPW);
            if !o.items.iter().any(|(_, _, p)| w1129::has_x_key(p)) {
                bad.push(format!("{name} {label} path: ItemPlain unknown key lost"));
            }
        }
    }
    let mut u = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), Uuid::new_v4());
    let kek = secrecy::SecretVec::new(vec![9u8; 32]);
    let sid = u.add_enclave_slot(&kek, 1_800_000_000_000);
    let base = u.serialize();
    assert_eq!(version_of(&base), 5);
    let planted = w1129::reseal(&base, FPW, |h| {
        set(h, "x_top", t("planted"));
        set(get_mut(h, "kdf").unwrap(), "x_kdf", i(1));
        if let Some(Value::Array(s)) = get_mut(h, "slots") {
            for slot in s.iter_mut() {
                set(slot, "x_slot", i(2));
            }
        }
    });
    let want = x_keys_anywhere(&planted);
    assert_eq!(want.len(), 4, "planted file");
    match LockedVault::parse(&planted).and_then(|l| l.unlock_with_kek(sid, &kek)) {
        Ok(v) => {
            let got = x_keys_anywhere(&v.serialize());
            if got != want {
                bad.push(format!("v5 kek path: {got:?}, want {want:?}"));
            }
        }
        Err(e) => bad.push(format!("v5 kek path: {e:?}")),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// pv05 at 5: 01 §7 "A `Malformed` text quotes at most 64 characters of a value read from the
/// file ... followed by `…`". Long hostile values in plaintext places of a file at 5 (record type,
/// kdf alg, vault id, created_at), long duplicated keys in the header and an ItemPlain, and wrong
/// types in an ItemPlain: no run of more than 64 planted characters, a cut quote ends in `…`,
/// the text stays short.
#[test]
fn pv05_malformed_text_quotes_at_most_64_characters_at_5() {
    let long = "A".repeat(5_000);
    let (v, h, key) = empty_base(5);
    let field = field5([2; 16], "f", "text", "v", 1_000);
    let plain = canon(item_plain("T", [1; 16], vec![field]));
    let good = seal_raw_items(v, &h, &key, &[([7; 16], 1_000, enc_raw(&plain))]);
    assert!(unlock_pw(&good).is_ok(), "control file at 5 opens");
    let raw = split(&good);
    let mut cases: Vec<(String, Vec<u8>)> = vec![];
    let mut body = raw.body.clone();
    set(&mut body[0], "t", Value::Text(long.clone()));
    cases.push(("record t".into(), join(raw.version, &raw.header, &body)));
    for (label, k, val) in [
        ("kdf alg", "alg", Value::Text("A".repeat(5_000))),
        ("vault_id text", "vault_id", Value::Text("A".repeat(5_000))),
        (
            "created_at text",
            "created_at",
            Value::Text("A".repeat(5_000)),
        ),
    ] {
        let mut hh = raw.header.clone();
        if k == "alg" {
            set(get_mut(&mut hh, "kdf").unwrap(), k, val);
        } else {
            set(&mut hh, k, val);
        }
        cases.push((label.into(), join(raw.version, &hh, &raw.body)));
    }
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
        build(5, Site::Header, &dup, 2, &[]),
    ));
    cases.push((
        "ItemPlain duplicate long key".into(),
        build(5, Site::ItemPlain, &dup, 2, &[]),
    ));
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
        match &r {
            Err(VaultError::Malformed(m)) => {
                let longest = m.split(|c| c != 'A').map(str::len).max().unwrap_or(0);
                seen.push(format!(
                    "{label}: {} chars, longest A-run {longest}",
                    m.chars().count()
                ));
                if longest > 64 {
                    bad.push(format!("{label}: quotes {longest} characters"));
                }
                if longest >= 32 && !m.contains(&format!("{}…", "A".repeat(longest))) {
                    bad.push(format!("{label}: a cut quote not followed by `…`"));
                }
                if m.chars().count() > 400 {
                    bad.push(format!(
                        "{label}: Malformed text of {} characters",
                        m.chars().count()
                    ));
                }
            }
            Ok(_) => seen.push(format!("{label}: Ok")),
            Err(e) => {
                let s = format!("{e:?}");
                let longest = s.split(|c| c != 'A').map(str::len).max().unwrap_or(0);
                if longest > 64 {
                    bad.push(format!("{label}: error quotes {longest} characters"));
                }
                seen.push(format!("{label}: {:.80}", s));
            }
        }
    }
    eprintln!("INFO at 5: {}", seen.join("\nINFO at 5: "));
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
