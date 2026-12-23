//! Bug hunt 2026-11-30: 01 §1 parse bounds (security review 2026-11-28 L-28 and the review of
//! its fix), the 256-slot cap, the header margin and its closure under every call, the KDF
//! combination rule `m_cost >= 8 × p_cost` (01 §2, I-26), and the "no usable slot would remain"
//! exception to the pre-3 opaque-slot drop (01 §2). Written from the spec text before reading the
//! source. A passing check shows the behaviour on these inputs only.
use spec_checks::*;
use uuid::Uuid;
use vault_core::*;

const FPW: &str = FIXTURE_PW;

fn parse(b: &[u8]) -> Result<LockedVault, VaultError> {
    LockedVault::parse(b)
}
fn unlock_pw(b: &[u8], p: &str) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(b).and_then(|l| l.unlock(&pw(p)))
}
fn kind<T>(r: &Result<T, VaultError>) -> String {
    match r {
        Ok(_) => "Ok".into(),
        Err(VaultError::Tampered(TamperKind::Item(_))) => "Tampered(Item)".into(),
        Err(VaultError::Malformed(_)) => "Malformed".into(),
        Err(e) => format!("{e:?}"),
    }
}
fn is_malformed<T>(r: &Result<T, VaultError>) -> bool {
    matches!(r, Err(VaultError::Malformed(_)))
}
fn rnd(n: usize) -> Vec<u8> {
    use rand::RngCore;
    let mut v = vec![0u8; n];
    rand::rngs::OsRng.fill_bytes(&mut v);
    v
}
fn slots_mut(h: &mut Value) -> &mut Vec<Value> {
    match get_mut(h, "slots").unwrap() {
        Value::Array(a) => a,
        _ => panic!("slots"),
    }
}
fn slot_count(b: &[u8]) -> usize {
    get(&split(b).header, "slots")
        .unwrap()
        .as_array()
        .unwrap()
        .len()
}
fn opaque(payload: usize) -> Value {
    map(vec![
        ("id", Value::Bytes(rnd(16))),
        ("kind", t("hwkey")),
        ("zz", Value::Bytes(vec![0x5a; payload])),
    ])
}
fn fake_password(payload: Option<usize>) -> Value {
    let mut e = vec![
        ("id", Value::Bytes(rnd(16))),
        ("kind", t("password")),
        ("nonce", Value::Bytes(rnd(24))),
        ("wrapped_key", Value::Bytes(rnd(48))),
        ("created_at", i(1)),
    ];
    if let Some(p) = payload {
        e.push(("zz", Value::Bytes(vec![0x5a; p])));
    }
    map(e)
}
fn unstamp(h: &mut Value) {
    if let Value::Map(e) = h {
        e.retain(|(k, _)| {
            !matches!(
                k.as_text(),
                Some("slots_modified_at") | Some("slots_device_id")
            )
        });
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Pad {
    Opaque,
    FakePassword,
}

/// A file at `version` (stamped or not) with one real password slot (`FPW`) plus `extra` padded
/// slots of `pad` kind carrying `per_slot` unknown bytes each, and a header-level unknown key of
/// `top` bytes. Sealed under the vault key by the ledger's own writer.
fn margin_file(
    version: u16,
    stamped: bool,
    extra: usize,
    pad: Pad,
    per_slot: usize,
    top: usize,
) -> Vec<u8> {
    let (_, mut h, key) = empty_base(version);
    if !stamped {
        unstamp(&mut h);
    }
    {
        let s = slots_mut(&mut h);
        for _ in 0..extra {
            s.push(match pad {
                Pad::Opaque => opaque(per_slot),
                Pad::FakePassword => fake_password(Some(per_slot)),
            });
        }
    }
    if top > 0 {
        set(&mut h, "x_pad", Value::Bytes(vec![0x41; top]));
    }
    // canonical first: the ledger's v1.1 digest is computed over the header as passed
    w1127::seal_file(version, &canon(h), &key, &[], &[])
}

/// Largest `x` in `lo..=hi` with `ok(x)` (assumes monotone; `ok(lo)` must hold).
fn max_ok(lo: usize, hi: usize, ok: impl Fn(usize) -> bool) -> usize {
    assert!(ok(lo), "lower bound {lo} must pass");
    if ok(hi) {
        return hi;
    }
    let (mut a, mut b) = (lo, hi);
    while b - a > 1 {
        let m = (a + b) / 2;
        if ok(m) {
            a = m;
        } else {
            b = m;
        }
    }
    a
}

/// 01 §1 parse bounds: "a header longer than 1 MiB (`MAX_HEADER_LEN`...) [is `Malformed`]; a
/// `header_len` past EOF stays `Truncated`". Checked with a real file whose `header_len` is
/// rewritten: past EOF at several sizes (incl. > 1 MiB) → Truncated; 1 MiB + 1 with the bytes
/// present → Malformed (before any decode: the bytes are not CBOR).
#[test]
fn pb01_header_len_bounds() {
    let b = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), Uuid::new_v4()).serialize();
    let mut bad = vec![];
    for hl in [
        b.len() as u32,
        (1 << 20) - 1,
        1 << 20,
        (1 << 20) + 1,
        u32::MAX,
    ] {
        let mut f = b.clone();
        f[6..10].copy_from_slice(&hl.to_be_bytes());
        let r = parse(&f);
        if !matches!(r, Err(VaultError::Truncated)) {
            bad.push(format!(
                "header_len {hl} past EOF: {} (want Truncated)",
                kind(&r)
            ));
        }
    }
    let mut f = b[..10].to_vec();
    let hl = (1u32 << 20) + 1;
    f[6..10].copy_from_slice(&hl.to_be_bytes());
    f.extend(std::iter::repeat_n(0xffu8, hl as usize + 100));
    let t0 = std::time::Instant::now();
    let r = parse(&f);
    if !is_malformed(&r) {
        bad.push(format!(
            "header_len 1 MiB + 1 present: {} (want Malformed)",
            kind(&r)
        ));
    }
    eprintln!("INFO 1 MiB + 1 header refused in {:?}", t0.elapsed());
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §1: "a header map or body array of indefinite length (every build writes them definite;
/// indefinite containers further in still parse)". A real v3 and v4 file rewritten with an
/// indefinite header map / body array → Malformed; an indefinite array as the value of an unknown
/// header key of a v3/v4 file whose digest covers the canonical re-encoding (01 §4 v3) parses,
/// unlocks, and re-parses after this build writes it (01 §1 write-and-reread rule).
#[test]
fn pb02_indefinite_top_levels() {
    let mut bad = vec![];
    // 2026-12-23 (package 4g): a row at 5, the version these bounds must keep checking.
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 3 and 4 removed.
    for version in [5u16] {
        let (_, h, key) = empty_base(version);
        let item = (
            *Uuid::new_v4().as_bytes(),
            5_000u64,
            item_plain("t", [1; 16], vec![]),
        );
        let b = build_file(version, &h, &key, &[item]);
        assert!(unlock_pw(&b, FPW).is_ok(), "v{version} base opens");
        let raw = split(&b);
        // indefinite header map
        let mut hb = vec![0xbf];
        if let Value::Map(e) = &raw.header {
            for (k, v) in e {
                hb.extend(enc(k));
                hb.extend(enc(v));
            }
        }
        hb.push(0xff);
        let mut f = b"RVLT".to_vec();
        f.extend(version.to_be_bytes());
        f.extend((hb.len() as u32).to_be_bytes());
        f.extend(&hb);
        f.extend(&raw.body_bytes);
        let r = parse(&f);
        if !is_malformed(&r) {
            bad.push(format!("v{version} indefinite header map: {}", kind(&r)));
        }
        // indefinite body array
        let mut f = b[..10 + raw.header_len as usize].to_vec();
        f.push(0x9f);
        for r in &raw.body {
            f.extend(enc(r));
        }
        f.push(0xff);
        let r = parse(&f);
        if !is_malformed(&r) {
            bad.push(format!("v{version} indefinite body array: {}", kind(&r)));
        }
        // indefinite array further in: unknown header key, digest over the canonical form
        let mut hv = h.clone();
        set(&mut hv, "x_ind", Value::Array(vec![i(1), i(2), i(3)]));
        let sealed = build_file(version, &hv, &key, &[]);
        let sraw = split(&sealed);
        let mut entries = vec![];
        if let Value::Map(e) = &sraw.header {
            for (k, v) in e {
                if k.as_text() == Some("x_ind") {
                    let mut raw_e = enc(k);
                    raw_e.extend([0x9f, 1, 2, 3, 0xff]);
                    entries.push(w1129::raw_entry(1, &raw_e));
                } else {
                    entries.push((k.clone(), v.clone()));
                }
            }
        }
        let hb = w1129::enc_raw(&Value::Map(entries));
        let recs: Vec<Vec<u8>> = sraw.body.iter().map(enc).collect();
        let f = w1129::join_raw(version, &hb, &recs);
        assert_ne!(
            hb, sraw.header_bytes,
            "raw header differs from the canonical one"
        );
        match unlock_pw(&f, FPW) {
            Ok(u) => {
                let again = u.serialize();
                if let Err(e) = unlock_pw(&again, FPW) {
                    bad.push(format!(
                        "v{version} indefinite inner array: re-save does not re-open: {e:?}"
                    ));
                }
            }
            Err(e) => bad.push(format!(
                "v{version} indefinite inner array (\"still parse\"): {e:?}"
            )),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §1: "A header holds at most 256 key slots of all kinds together, opaque ones included
/// (`MAX_SLOTS`; more is `Malformed`, and no call adds a slot past 256: `try_add_enclave_slot`
/// returns an error there, while the older `add_enclave_slot` has no error channel and panics)";
/// 02 `try_add_enclave_slot`: "`Malformed` at 256 slots, vault unchanged".
#[test]
fn pb06_slot_cap_and_try_add() {
    let mut bad = vec![];
    // 2026-12-23 (package 4g): a row at 5, the version these bounds must keep checking.
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 3 and 4 removed.
    for version in [5u16] {
        for pad in [Pad::Opaque, Pad::FakePassword] {
            for (total, want_ok) in [(256usize, true), (257, false)] {
                let (_, mut h, key) = empty_base(version);
                for _ in 1..total {
                    slots_mut(&mut h).push(match pad {
                        Pad::Opaque => opaque(4),
                        Pad::FakePassword => fake_password(None),
                    });
                }
                let f = w1127::seal_file(version, &h, &key, &[], &[]);
                let r = unlock_pw(&f, FPW);
                if r.is_ok() != want_ok || (!want_ok && !is_malformed(&r)) {
                    bad.push(format!("v{version} {pad:?} {total} slots: {}", kind(&r)));
                }
                if let Ok(mut u) = r {
                    let before = u.serialize();
                    let n0 = slot_count(&before);
                    let kek = secrecy::SecretVec::new(vec![3u8; 32]);
                    let tr = u.try_add_enclave_slot(&kek, 9_000);
                    if !is_malformed(&tr) {
                        bad.push(format!(
                            "v{version} {pad:?} 256 slots: try_add_enclave_slot {}",
                            kind(&tr)
                        ));
                    }
                    let after = u.serialize();
                    if slot_count(&after) != n0 {
                        bad.push(format!(
                            "v{version} {pad:?}: try_add changed slots {n0} -> {}",
                            slot_count(&after)
                        ));
                    }
                    let mut u2 = unlock_pw(&f, FPW).unwrap();
                    let p = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        u2.add_enclave_slot(&kek, 9_000)
                    }));
                    if p.is_ok() {
                        bad.push(format!(
                            "v{version} {pad:?}: add_enclave_slot at 256 did not panic"
                        ));
                    }
                }
            }
        }
    }
    // 2026-12-23: the 255-slot part (at 4) removed; checked at 5 by
    // `pb06_at_5_try_add_fills_the_last_of_256_slots`.
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §1: "A header holds at most 256 key slots of all kinds together, opaque ones included
/// (`MAX_SLOTS`; more is `Malformed`, and no call adds a slot past 256: `try_add_enclave_slot`
/// returns an error there ...)". At 5 (2026-12-23, replacing pb06's part at 4): with 255 slots
/// (the real password slot and 254 padding slots of either kind), `try_add_enclave_slot`
/// succeeds; the saved file holds 256 slots, parses, opens with the password and through the
/// new slot with its KEK; a further `try_add_enclave_slot` is `Malformed` and changes nothing.
#[test]
fn pb06_at_5_try_add_fills_the_last_of_256_slots() {
    let mut bad = vec![];
    let kek = || secrecy::SecretVec::new(vec![3u8; 32]);
    for pad in [Pad::Opaque, Pad::FakePassword] {
        let (version, mut h, key) = empty_base(5);
        for _ in 1..255 {
            slots_mut(&mut h).push(match pad {
                Pad::Opaque => opaque(4),
                Pad::FakePassword => fake_password(None),
            });
        }
        let f = w1127::seal_file(version, &h, &key, &[], &[]);
        if slot_count(&f) != 255 || version_of(&f) != 5 {
            bad.push(format!(
                "{pad:?}: base {} slots at {}",
                slot_count(&f),
                version_of(&f)
            ));
        }
        let mut u = match unlock_pw(&f, FPW) {
            Ok(u) => u,
            Err(e) => {
                bad.push(format!("{pad:?}: 255 slots do not open: {e:?}"));
                continue;
            }
        };
        let added = match u.try_add_enclave_slot(&kek(), 9_000) {
            Ok(id) => id,
            Err(e) => {
                bad.push(format!("{pad:?}, 255 slots: try_add_enclave_slot {e:?}"));
                continue;
            }
        };
        let out = u.serialize();
        if slot_count(&out) != 256 || version_of(&out) != 5 || parse(&out).is_err() {
            bad.push(format!(
                "{pad:?}, 255 + 1: {} slots at {}, parses {}",
                slot_count(&out),
                version_of(&out),
                parse(&out).is_ok()
            ));
        }
        if let Err(e) = unlock_pw(&out, FPW) {
            bad.push(format!("{pad:?}, 256 slots: password {e:?}"));
        }
        if let Err(e) = parse(&out).and_then(|l| l.unlock_with_kek(added, &kek())) {
            bad.push(format!("{pad:?}, 256 slots: the added slot {e:?}"));
        }
        let more = u.try_add_enclave_slot(&kek(), 9_001);
        if !is_malformed(&more) || slot_count(&u.serialize()) != 256 {
            bad.push(format!(
                "{pad:?}, 256 slots: a further try_add {} leaves {}",
                kind(&more),
                slot_count(&u.serialize())
            ));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Every call 01 §1 names on a vault unlocked from `f` ("the first-save stamp, an upgrade, a
/// rotation, slot adds, a password change, a merge adoption") must give a file that parses and
/// opens. Returns the failures.
fn closure_failures(label: &str, f: &[u8]) -> Vec<String> {
    let mut bad = vec![];
    let reopen = |what: &str, b: Vec<u8>, p: &str, bad: &mut Vec<String>| {
        if let Err(e) = unlock_pw(&b, p) {
            let hl = u32::from_be_bytes([b[6], b[7], b[8], b[9]]);
            bad.push(format!(
                "{label}: after {what}: {} (header {hl} bytes)",
                kind::<()>(&Err(e))
            ));
        }
    };
    let open = || unlock_pw(f, FPW).unwrap();
    reopen("plain save", open().serialize(), FPW, &mut bad);
    {
        let mut u = open();
        u.change_password(&pw(FPW), &pw("pw two"), KdfParams::for_tests(), 9_000)
            .unwrap();
        reopen("change_password", u.serialize(), "pw two", &mut bad);
    }
    {
        let mut u = open();
        match u.try_add_enclave_slot(&secrecy::SecretVec::new(vec![4u8; 32]), 9_000) {
            Ok(_) => reopen("try_add_enclave_slot", u.serialize(), FPW, &mut bad),
            Err(VaultError::Malformed(_)) => {}
            Err(e) => bad.push(format!("{label}: try_add_enclave_slot {e:?}")),
        }
    }
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the `upgrade_format` step removed.
    {
        let mut u = open();
        u.rotate_vault_key(&pw(FPW), 9_000).unwrap();
        reopen("rotate_vault_key", u.serialize(), FPW, &mut bad);
    }
    {
        let mut u = open();
        u.change_password_and_rotate(&pw(FPW), &pw("pw three"), KdfParams::for_tests(), 9_000)
            .unwrap();
        reopen(
            "change_password_and_rotate",
            u.serialize(),
            "pw three",
            &mut bad,
        );
    }
    // merge adoption: ours removed every padded slot at 10 s (small header); the peer kept them
    // and re-stamped its big header at 21 s; ours adopts the big header.
    {
        let mut peer = open();
        peer.change_password(&pw(FPW), &pw(FPW), KdfParams::for_tests(), 21_000)
            .unwrap();
        let pf = peer.serialize();
        match unlock_pw(&pf, FPW) {
            Ok(theirs) => {
                let mut ours = open();
                let ids: Vec<Vec<u8>> = get(&split(f).header, "slots")
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .iter()
                    .skip(1)
                    .map(|s| bytes_of(get(s, "id").unwrap()))
                    .collect();
                for id in ids {
                    let _ = ours.remove_slot(Uuid::from_slice(&id).unwrap(), 10_000);
                }
                let small = ours.serialize();
                let rep = ours.merge_from(&theirs).unwrap();
                if !rep.header_updated {
                    eprintln!(
                        "INFO {label}: merge did not adopt the peer header ({} -> {} slots)",
                        slot_count(&small),
                        slot_count(&pf)
                    );
                }
                reopen(
                    "merge adopting a later, larger peer header",
                    ours.serialize(),
                    FPW,
                    &mut bad,
                );
            }
            Err(e) => bad.push(format!("{label}: peer file {e:?}")),
        }
    }
    bad
}

/// 01 §1 "Header margin": "over the header map, its `kdf` map and every element of `slots`, the
/// bytes of entries with an unknown key ... may total at most `MAX_HEADER_LEN − 64 KiB` (983 040
/// bytes); more is `Malformed`. ... the longest header that parses is 1 023 482 bytes and no call
/// or sequence of calls (the first-save stamp, an upgrade, a rotation, slot adds, a password
/// change, a merge adoption) can turn a header that parses into one this build refuses, whoever
/// wrote it". For each shape (v1/v2/v3/v4, stamped or not, padded with opaque slots or with fake
/// password slots carrying unknown keys, 255 or 256 slots), the ledger searches the largest
/// padding that parses, checks one byte more is Malformed, the header is at most 1 023 482 bytes,
/// and runs every named call on the largest file.
#[test]
fn pb07_header_margin_edge_and_closure() {
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 1 to 4 removed.
    let shapes: Vec<(u16, bool, usize, Pad)> = vec![
        // 2026-12-23 (package 4g): rows at 5 (a header at 5 is always stamped, 01 §9 fixtures).
        (5, true, 255, Pad::Opaque),
        (5, true, 255, Pad::FakePassword),
    ];
    let mut bad = vec![];
    for (version, stamped, extra, pad) in shapes {
        let label = format!("v{version} stamped={stamped} {}+1 slots {pad:?}", extra);
        let ok = |s: usize, top: usize| {
            parse(&margin_file(version, stamped, extra, pad, s, top)).is_ok()
        };
        let s = max_ok(0, 6_000, |s| ok(s, 0));
        let top = max_ok(0, 4_000, |r| ok(s, r));
        let f = margin_file(version, stamped, extra, pad, s, top);
        let g = margin_file(version, stamped, extra, pad, s, top + 1);
        let hl = u32::from_be_bytes([f[6], f[7], f[8], f[9]]);
        let unknown = extra * (enc(&t("zz")).len() + enc(&Value::Bytes(vec![0; s])).len())
            + if top > 0 {
                enc(&t("x_pad")).len() + enc(&Value::Bytes(vec![0; top])).len()
            } else {
                0
            };
        eprintln!(
            "INFO {label}: largest per-slot pad {s}, top pad {top}, header {hl} bytes, ledger-counted unknown bytes {unknown}"
        );
        let rg = parse(&g);
        if !is_malformed(&rg) {
            bad.push(format!(
                "{label}: one byte past the edge: {} (want Malformed)",
                kind(&rg)
            ));
        }
        if hl > 1_023_482 {
            bad.push(format!(
                "{label}: a {hl}-byte header parses (spec: longest 1 023 482)"
            ));
        }
        if unknown > 983_040 + 255 * 8 {
            bad.push(format!(
                "{label}: {unknown} unknown bytes parse (spec: at most 983 040)"
            ));
        }
        match unlock_pw(&f, FPW) {
            Ok(_) => bad.extend(closure_failures(&label, &f)),
            Err(e) => bad.push(format!("{label}: largest file does not open: {e:?}")),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 01 §2 KDF acceptance range: "`m_cost >= 8 × p_cost` KiB ... The parser rejects anything outside
/// as `Malformed` before any Argon2 run ...; creation enforces the same range." Parse of a real
/// header with (m, p) each side of the rule; `KdfParams::validate` agrees; refused files are
/// refused fast (no Argon2).
#[test]
fn kd01_m_cost_at_least_8_p_cost() {
    let mut bad = vec![];
    let cases: Vec<(u32, u32, bool)> = vec![
        (8, 1, true),
        (7, 1, false),
        (32, 4, true),
        (31, 4, false),
        (512, 64, true),
        (511, 64, false),
        (16, 2, true),
        (15, 2, false),
    ];
    // 2026-12-23 (package 4g): a row at 5.
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 1, 3 and 4 removed.
    for version in [5u16] {
        let (_, h, key) = empty_base(version);
        for (m, p, want_ok) in &cases {
            let mut hh = h.clone();
            let kdf = get_mut(&mut hh, "kdf").unwrap();
            set(kdf, "m_cost", i(*m as u64));
            set(kdf, "p_cost", i(*p as u64));
            set(kdf, "t_cost", i(1));
            let f = w1127::seal_file(version, &hh, &key, &[], &[]);
            let t0 = std::time::Instant::now();
            let r = parse(&f);
            if r.is_ok() != *want_ok || (!want_ok && !is_malformed(&r)) {
                bad.push(format!(
                    "v{version} parse m={m} p={p}: {} in {:?}",
                    kind(&r),
                    t0.elapsed()
                ));
            }
        }
    }
    for (m, p, want_ok) in &cases {
        let k = KdfParams {
            m_cost_kib: *m,
            t_cost: 1,
            p_cost: *p,
            salt: [9; 32],
        };
        if k.validate().is_ok() != *want_ok {
            bad.push(format!("validate m={m} p={p}: {:?}", k.validate().is_ok()));
        }
        if !want_ok {
            let created = std::panic::catch_unwind(|| {
                UnlockedVault::create(&pw(FPW), k.clone(), Uuid::new_v4()).serialize()
            });
            match created {
                Err(_) => {}
                Ok(b) => {
                    let r = parse(&b);
                    bad.push(format!(
                        "create with m={m} p={p} succeeded; its file parses as {}",
                        kind(&r)
                    ));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

// ---------------------------------------------------------------------------------------------
// 2026-12-23 (removal of formats 1 to 4, package 4g): the parse bounds of 01 §1 hold "in every
// version"; pb03, pb04, pb05 and pb09 ran on files at 3 or 4 only. The same rules on a file at 5
// written by the ledger's own writer under the real key (items without fields, so no value id is
// needed).
// ---------------------------------------------------------------------------------------------

fn base5(n: u64) -> Vec<u8> {
    let (_, h, key) = empty_base(5);
    let items: Vec<_> = (0..n)
        .map(|k| {
            (
                *Uuid::new_v4().as_bytes(),
                5_000u64 + k,
                item_plain("t", [1; 16], vec![]),
            )
        })
        .collect();
    let b = build_file(5, &h, &key, &items);
    assert_eq!(version_of(&b), 5);
    assert!(unlock_pw(&b, FPW).is_ok(), "base at 5 opens");
    b
}

/// pb03 at 5: 01 §1 "a body array that declares more than `body_len / 64` records" is
/// `Malformed` before decoding; the true count re-spelled opens.
#[test]
fn pb03_record_count_bound_at_5() {
    let b = base5(3);
    let raw = split(&b);
    let hend = 10 + raw.header_len as usize;
    let recs: Vec<u8> = raw.body.iter().flat_map(enc).collect();
    let mut bad = vec![];
    for (label, head) in [
        ("2^32-1", vec![0x9a, 0xff, 0xff, 0xff, 0xff]),
        (
            "2^64-1",
            vec![0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        ("body_len/64 + 1", {
            let n = (recs.len() + 2) / 64 + 1;
            assert!(n > 4);
            vec![0x98, n as u8]
        }),
    ] {
        let mut f = b[..hend].to_vec();
        f.extend(&head);
        f.extend(&recs);
        let t0 = std::time::Instant::now();
        let r = parse(&f);
        let el = t0.elapsed();
        if !is_malformed(&r) || el.as_secs() >= 1 {
            bad.push(format!("{label} records declared: {} in {el:?}", kind(&r)));
        }
    }
    let mut f = b[..hend].to_vec();
    f.push(0x84);
    f.extend(&recs);
    if unlock_pw(&f, FPW).is_err() {
        bad.push("true count re-spelled opens".into());
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// pb04 at 5: 01 §1 unknown entries of one plaintext map over 64 KiB, 4 096 CBOR items or a
/// nesting of 16 are `Malformed`, in the header, the `kdf` map, a password slot, an item record
/// and the manifest record; below each cap the file parses; a 5 MiB `ct` passes.
#[test]
fn pb04_unknown_entry_caps_per_map_at_5() {
    let base = base5(1);
    let nested = |d: usize| {
        let mut v = i(1);
        for _ in 0..d {
            v = Value::Array(vec![v]);
        }
        v
    };
    let ints = |n: usize| Value::Array((0..n).map(|k| i((k % 20) as u64)).collect());
    let values: Vec<(&str, Value, bool)> = vec![
        ("60 KiB bytes", Value::Bytes(vec![1; 60 * 1024]), true),
        ("70 KiB bytes", Value::Bytes(vec![1; 70 * 1024]), false),
        ("4 000 items", ints(4_000), true),
        ("5 000 items", ints(5_000), false),
        ("depth 14", nested(14), true),
        ("depth 18", nested(18), false),
    ];
    let mut bad = vec![];
    for site in ["header", "kdf", "slot", "item record", "manifest record"] {
        for (label, val, want_ok) in &values {
            let raw = split(&base);
            let mut h = raw.header.clone();
            let mut body = raw.body.clone();
            match site {
                "header" => set(&mut h, "x_big", val.clone()),
                "kdf" => set(get_mut(&mut h, "kdf").unwrap(), "x_big", val.clone()),
                "slot" => set(&mut slots_mut(&mut h)[0], "x_big", val.clone()),
                "item record" => set(&mut body[0], "x_big", val.clone()),
                _ => {
                    let n = body.len();
                    set(&mut body[n - 1], "x_big", val.clone())
                }
            }
            let f = join(
                5,
                &canon(h),
                &body.into_iter().map(canon).collect::<Vec<_>>(),
            );
            let r = parse(&f);
            if r.is_ok() != *want_ok || (r.is_err() && !is_malformed(&r)) {
                bad.push(format!("{site}: {label}: {}", kind(&r)));
            }
        }
    }
    let raw = split(&base);
    let mut body = raw.body.clone();
    set(&mut body[0], "ct", Value::Bytes(vec![7; 5 << 20]));
    let r = parse(&join(5, &raw.header, &body));
    if r.is_err() {
        bad.push(format!("5 MiB ct: {}", kind(&r)));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// pb05 at 5: 01 §1 "unknown entries of the whole file that together exceed 1 048 576 CBOR items"
/// are `Malformed`: 200 records with 4 000 unknown items each parse, 300 do not.
#[test]
fn pb05_whole_file_unknown_item_cap_at_5() {
    let base = base5(1);
    let raw = split(&base);
    let tmpl = raw.body[0].clone();
    let man = raw.body[1].clone();
    let arr = Value::Array((0..4_000).map(|k| i((k % 20) as u64)).collect());
    let mut bad = vec![];
    for (n, want_ok) in [(200usize, true), (300, false)] {
        let mut body = vec![];
        for _ in 0..n {
            let mut r = tmpl.clone();
            set(&mut r, "id", Value::Bytes(rnd(16)));
            set(&mut r, "x_many", arr.clone());
            body.push(canon(r));
        }
        body.push(man.clone());
        let r = parse(&join(5, &raw.header, &body));
        if r.is_ok() != want_ok || (!want_ok && !is_malformed(&r)) {
            bad.push(format!("{n} records x 4 000 unknown items: {}", kind(&r)));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// pb09 at 5: 01 §1 a known record key that appears a second time "is `Malformed` at that entry,
/// before its value is read" (bug hunt 2026-11-30 F1). An item record repeating `"t": 0` 20 million
/// times in a file at 5, opened in a child: `Malformed` within 5 s and under 200 MiB.
#[test]
fn pb09_record_with_repeated_known_keys_is_refused_cheaply_at_5() {
    let b = base5(1);
    let raw = split(&b);
    let hend = 10 + raw.header_len as usize;
    let d = tempdir();
    let n = 20_000_000u32;
    let mut rec = vec![0xba];
    rec.extend(n.to_be_bytes());
    for _ in 0..n {
        rec.extend([0x61, b't', 0x00]);
    }
    let mut f = b[..hend].to_vec();
    f.push(0x82);
    f.extend(&rec);
    f.extend(enc(&raw.body[1]));
    let p = d.path().join("dup5.bin");
    std::fs::write(&p, &f).unwrap();
    let t0 = std::time::Instant::now();
    let (out, st) = run_child("open_file", &[p.to_str().unwrap(), FPW], 60, 6144);
    let el = t0.elapsed();
    let peak: u64 = st
        .split("peak=")
        .nth(1)
        .and_then(|s| s.split("MB").next())
        .and_then(|s| s.parse().ok())
        .unwrap_or(u64::MAX);
    eprintln!("INFO at 5: {out} [{st}] in {el:?}");
    assert!(
        out.starts_with("ERR Malformed") && el.as_secs() < 5 && peak <= 200,
        "{n} repeated known keys at 5: {out} [{st}] in {el:?}"
    );
}
