//! Bug hunt 2026-12-22 (format 5 and the five commits after the 2026-12-07 hunt). Checks written
//! from `specs/` 00 to 05, `README.md` and `docs/format-5-design.md` (revision 3 plus "Revision 4
//! — as built") BEFORE reading the source. Each check quotes the sentence it tests.
//!
//! Areas: derived ids on upgrade against an independent UUIDv5; the read normal form of a hostile
//! version 5 file (sealed by this ledger's own writer under the real key); names a version 4 file
//! carries as unknown keys that become known at 5; importers writing at 4 and 5; attachments
//! across an upgrade and a key replacement; restore and backups across versions; a mixed fleet
//! where one device keeps writing version 4 files; the CLI at version 5 driven as a child process
//! (the shell checks are in `cli/hunt_1222.sh`); corruption sweeps over the version 5 fixtures.
//!
//! A value id (`rev`) or a secret value is never printed: ids are compared with `==`, and a
//! failure names the case only. A passing check shows the behaviour on these inputs only.
use secrecy::ExposeSecret;
use spec_checks::*;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use uuid::Uuid;
use vault_core::*;
use vault_sync::{NoopHooks, SyncedVault};

const P: &str = FIXTURE_PW;
/// A fixed "now" well above every stamp used below.
const M: u64 = 1_700_000_100_000;
type V = UnlockedVault;

// ---------------------------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------------------------

fn open_b(b: &[u8]) -> Result<V, VaultError> {
    LockedVault::parse(b)?.unlock(&pw(P))
}
fn uid() -> [u8; 16] {
    Uuid::new_v4().into_bytes()
}
fn by(x: &[u8]) -> Value {
    Value::Bytes(x.to_vec())
}
fn with(mut m: Value, k: &str, v: Value) -> Value {
    set(&mut m, k, v);
    m
}
fn hentry(value: &str, at: u64, fid: Option<[u8; 16]>, rev: Option<Value>) -> Value {
    let mut e = vec![("value", t(value)), ("replaced_at", i(at))];
    if let Some(f) = fid {
        e.push(("field_id", by(&f)));
    }
    if let Some(r) = rev {
        e.push(("rev", r));
    }
    map(e)
}
/// 01 §9 "Version 5" / design §6: field form "v" || value under the field id.
fn dv(fid: &[u8; 16], value: &str) -> Vec<u8> {
    let mut n = b"v".to_vec();
    n.extend_from_slice(value.as_bytes());
    uuid5(fid, &n).to_vec()
}
/// design §6: history form "h" || replaced_at as u64 big-endian || value, under the field id or,
/// for an entry without one, the item id.
fn dh(ns: &[u8; 16], at: u64, value: &str) -> Vec<u8> {
    let mut n = b"h".to_vec();
    n.extend_from_slice(&at.to_be_bytes());
    n.extend_from_slice(value.as_bytes());
    uuid5(ns, &n).to_vec()
}
fn arr(v: &Value, k: &str) -> Vec<Value> {
    get(v, k)
        .and_then(|x| x.as_array().cloned())
        .unwrap_or_default()
}
fn b16(v: &Value) -> [u8; 16] {
    bytes_of(v).try_into().unwrap()
}
/// Every 16-byte id under "rev" (fields, history) and in `prior` / `removed_history_ids` of
/// every item of a file, decrypted independently.
fn revs_in(bytes: &[u8]) -> Vec<Vec<u8>> {
    let o = indep::open_file(bytes, P);
    let mut out = vec![];
    for (_, _, plain) in &o.items {
        for f in arr(plain, "fields") {
            if let Some(r) = get(&f, "rev") {
                out.push(bytes_of(r));
            }
            for p in arr(&f, "prior") {
                if let Some(a) = p.as_array() {
                    out.push(bytes_of(&a[0]));
                }
            }
        }
        for h in arr(plain, "history") {
            if let Some(r) = get(&h, "rev") {
                out.push(bytes_of(r));
            }
        }
        for m in arr(plain, "removed_history_ids") {
            if let Some(r) = get(&m, "rev") {
                out.push(bytes_of(r));
            }
        }
    }
    out
}
/// Whether `text` shows any of `ids` in a common spelling: lowercase or uppercase hex, the
/// hyphenated UUID form, or Rust's `Debug` of a byte array.
fn shows(text: &str, ids: &[Vec<u8>]) -> bool {
    ids.iter().any(|id| {
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let u = Uuid::from_slice(id)
            .map(|u| u.to_string())
            .unwrap_or_default();
        let dbg = format!("{:?}", &id[..6]);
        let dbg = &dbg[..dbg.len() - 1];
        text.contains(&hex)
            || text.contains(&hex.to_uppercase())
            || (!u.is_empty() && (text.contains(&u) || text.contains(&u.to_uppercase())))
            || text.contains(dbg)
    })
}
/// A version `version` file with the given items, on a fresh base (fresh vault id and key).
fn file(version: u16, items: &[([u8; 16], u64, Value)]) -> Vec<u8> {
    let (v, h, k) = empty_base(version);
    build_file(v, &h, &k, items)
}
fn now() -> u64 {
    dev::now_ms()
}
fn pkg_with(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let pkg = dir.join(name);
    std::fs::create_dir_all(pkg.join("attachments")).unwrap();
    std::fs::set_permissions(&pkg, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(pkg.join("vault.bin"), bytes).unwrap();
    pkg
}
fn sv(pkg: &Path) -> SyncedVault {
    let mut s = SyncedVault::open(pkg, Uuid::new_v4(), Arc::new(NoopHooks)).unwrap();
    s.set_backups_dir(Some(dev::backups_root(pkg)));
    s.unlock(&pw(P)).unwrap();
    s
}
fn disk(pkg: &Path) -> (u16, u64) {
    let b = std::fs::read(pkg.join("vault.bin")).unwrap();
    let h = LockedVault::parse(&b).unwrap().header().clone();
    (h.format_version, h.key_epoch)
}
fn ver(v: &V) -> u16 {
    v.header().format_version
}
fn titles(v: &V) -> Vec<String> {
    let mut t: Vec<String> = v.items().map(|i| i.title.clone()).collect();
    t.sort();
    t
}
fn cli_exe() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/vault")
}
fn cli(pkg: &Path, env: &[(&str, &str)], args: &[&str]) -> (i32, String) {
    let mut c = std::process::Command::new(cli_exe());
    c.arg("--vault")
        .arg(pkg)
        .args(["--password-env", "QA_MPW"])
        .args(args)
        .env("QA_MPW", P)
        .env("VAULT_BACKUPS_DIR", dev::backups_root(pkg))
        .env("VAULT_DEV_KDF", "1")
        .env("VAULT_CLI_SKIP_QUARANTINE_MARK", "1")
        .env("VAULT_DEVICE_ID", "11111111-2222-4333-8444-555555555555")
        .env_remove("VAULT_FILE");
    c.envs(env.iter().copied());
    let out = c.output().unwrap();
    let mut s = String::from_utf8_lossy(&out.stdout).into_owned();
    s.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.code().unwrap_or(-1), s)
}
fn ensure_cli() {
    assert!(
        cli_exe().exists(),
        "build the CLI first: cargo build -p vault-cli"
    );
}

/// A version 4 file with one item: a password field holding "pw-now", a text field, and three
/// history entries: one of the field, one without `field_id`, one stamped after the item.
struct Crafted {
    bytes: Vec<u8>,
    item: [u8; 16],
    fpw: [u8; 16],
    ftext: [u8; 16],
}
fn crafted_v4() -> Crafted {
    let (item, fpw, ftext) = (uid(), uid(), uid());
    let plain = with(
        item_plain(
            "crafted",
            [7; 16],
            vec![
                field_v(Some(fpw), "password", "password", "pw-now", M),
                field_v(Some(ftext), "username", "text", "user-1", M - 5),
            ],
        ),
        "history",
        Value::Array(vec![
            hentry("pw-old1", M - 10, Some(fpw), None),
            hentry("pw-noid", M - 20, None, None),
            hentry("pw-future", M + 50_000, Some(fpw), None),
        ]),
    );
    Crafted {
        bytes: file(4, &[(item, M, plain)]),
        item,
        fpw,
        ftext,
    }
}

// ---------------------------------------------------------------------------------------------
// h22_c01..c05: the upgrade to 5
// ---------------------------------------------------------------------------------------------

/// design §6: "a field's `rev` = UUIDv5(namespace = field id, name = "v" ‖ value); a history
/// entry's `rev` = UUIDv5(namespace = field id, or the item id when the entry has none, name =
/// "h" ‖ replaced_at ‖ value)"; "the history form is "h" ‖ `replaced_at` as u64 big-endian ‖
/// value"; §4 "established by clamping when a pre-5 file is read (ids are derived first, then
/// stamps are clamped)"; 02 `upgrade_format` "nothing is restamped". Computed here with this
/// ledger's own SHA-1 UUIDv5.
#[test]
fn h22_c01_upgrade_derives_the_documented_ids_and_restamps_nothing() {
    let c = crafted_v4();
    let mut v = open_b(&c.bytes).expect("crafted v4 opens");
    assert_eq!(ver(&v), 4);
    let it = v.get(Uuid::from_bytes(c.item)).unwrap();
    assert!(
        it.fields.iter().all(|f| f.rev.is_none()) && it.history.iter().all(|h| h.rev.is_none()),
        "02: `rev` is None below 5"
    );
    v.upgrade_format(&pw(P), M + 999_999).unwrap();
    assert_eq!(ver(&v), 5);
    let out = v.serialize();
    let o = indep::open_file(&out, P);
    let mut bad = vec![];
    let (_, ma, plain) = &o.items[0];
    if *ma != M {
        bad.push(format!("record modified_at moved {M} -> {ma}"));
    }
    for f in arr(plain, "fields") {
        let fid = b16(get(&f, "id").unwrap());
        let val = get(&f, "value").unwrap().as_text().unwrap().to_string();
        let want = dv(&fid, &val);
        match get(&f, "rev") {
            Some(r) if bytes_of(r) == want => {}
            Some(_) => bad.push(format!(
                "field {}: rev is not the field-form id",
                get(&f, "name").unwrap().as_text().unwrap()
            )),
            None => bad.push("field without rev at 5".into()),
        }
        let fma = u64_of(get(&f, "modified_at").unwrap());
        let orig = if fid == c.fpw { M } else { M - 5 };
        if fma != orig {
            bad.push(format!("field stamp moved {orig} -> {fma}"));
        }
        if !arr(&f, "prior").is_empty() {
            bad.push("design §6: `prior` starts empty".into());
        }
    }
    let hist = arr(plain, "history");
    if hist.len() != 3 {
        bad.push(format!("history entries {} != 3", hist.len()));
    }
    for h in &hist {
        let val = get(h, "value").unwrap().as_text().unwrap().to_string();
        let at = u64_of(get(h, "replaced_at").unwrap());
        let r = get(h, "rev").map(bytes_of);
        let (ns, orig_at) = match val.as_str() {
            "pw-old1" => (c.fpw, M - 10),
            "pw-noid" => (c.item, M - 20),
            "pw-future" => (c.fpw, M + 50_000),
            _ => {
                bad.push("unexpected history value".into());
                continue;
            }
        };
        if r.as_deref() != Some(&dh(&ns, orig_at, &val)[..]) {
            bad.push(format!(
                "entry {val}: rev is not UUIDv5(ns, \"h\"||{orig_at}||value) (derived before clamping)"
            ));
        }
        if at > M {
            bad.push(format!(
                "entry {val}: replaced_at {at} > item modified_at {M} (§4 invariant)"
            ));
        }
        if val != "pw-future" && at != orig_at {
            bad.push(format!("entry {val}: replaced_at moved {orig_at} -> {at}"));
        }
    }
    let _ = c.ftext;
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 `upgrade_format`: "no-op when current"; and "stamps the header at its own
/// `slots_modified_at` + 1 whatever `now` is". A second upgrade must not move the stamp again.
#[test]
fn h22_c02_upgrade_at_5_is_a_no_op() {
    let mut v = open_b(&crafted_v4().bytes).unwrap();
    v.upgrade_format(&pw(P), M).unwrap();
    let h1 = v.header().clone();
    let snap1 = snap_vault(&v);
    v.upgrade_format(&pw(P), M + 10_000_000).unwrap();
    assert_eq!(
        v.header().slots_modified_at,
        h1.slots_modified_at,
        "second upgrade moved the stamp"
    );
    assert_eq!(snap_vault(&v), snap1, "second upgrade changed items");
}

/// 02 `upgrade_format(password, ..)` takes the password (01 §9 the version "moves only through
/// password-taking calls"); a wrong one must change nothing.
#[test]
fn h22_c03_upgrade_with_a_wrong_password_changes_nothing() {
    let mut v = open_b(&crafted_v4().bytes).unwrap();
    let before = (v.header().clone(), snap_vault(&v));
    let r = v.upgrade_format(&pw("not the password"), M);
    assert!(matches!(r, Err(VaultError::WrongPassword)), "got {r:?}");
    assert_eq!(ver(&v), 4);
    assert_eq!(v.header().slots_modified_at, before.0.slots_modified_at);
    assert_eq!(snap_vault(&v), before.1);
}

/// 01 §9 "Version 5": `upgrade_format` "with the same contract as for 4 (non-password slots
/// dropped, Touch ID re-enrolled ...)".
#[test]
fn h22_c04_upgrade_drops_enclave_slots() {
    let mut v = open_b(&crafted_v4().bytes).unwrap();
    let kek = secrecy::SecretVec::new(vec![9u8; 32]);
    v.try_add_enclave_slot(&kek, M).unwrap();
    let kinds = |v: &V| -> Vec<String> {
        let b = v.serialize();
        arr(&split(&b).header, "slots")
            .iter()
            .map(|s| get(s, "kind").unwrap().as_text().unwrap().to_string())
            .collect()
    };
    assert!(kinds(&v).contains(&"enclave".to_string()));
    v.upgrade_format(&pw(P), M).unwrap();
    assert_eq!(kinds(&v), vec!["password".to_string()]);
}

/// 02 `change_password_and_rotate`: "a vault below version 4 is first moved to the current
/// version, 5 since 2026-12-19 (01 §9), and a vault at 4 or 5 keeps its version"; 01 §9 "A vault
/// at 4 keeps its version through a key rotation; one below 4 lands on 5"; 01 §2 "ending at epoch
/// 1"; `change_password` alone never moves the version ("A save never changes a file's version").
#[test]
fn h22_c05_key_operations_by_starting_version() {
    let mut bad = vec![];
    for (fx, start) in [
        ("v1-basic.vault", 1u16),
        ("v2-basic.vault", 2),
        ("v3-basic.vault", 3),
        ("v4-basic.vault", 4),
        ("v5-basic.vault", 5),
    ] {
        let base = open_b(&fixture(fx)).unwrap();
        assert_eq!(ver(&base), start);
        let e0 = base.key_epoch();
        // plain rotation
        let mut a = open_b(&fixture(fx)).unwrap();
        a.rotate_vault_key(&pw(P), M).unwrap();
        let want = if start < 4 { 5 } else { start };
        if ver(&a) != want || a.key_epoch() != e0 + 1 {
            bad.push(format!(
                "{fx}: rotate -> v{} epoch {} (want v{want} epoch {})",
                ver(&a),
                a.key_epoch(),
                e0 + 1
            ));
        }
        let b = open_b(&a.serialize());
        if b.is_err() {
            bad.push(format!("{fx}: rotated file does not open: {:?}", b.err()));
        }
        // change + rotate
        let mut c = open_b(&fixture(fx)).unwrap();
        c.change_password_and_rotate(&pw(P), &pw("new pass 1222"), KdfParams::for_tests(), M)
            .unwrap();
        if ver(&c) != want || c.key_epoch() != e0 + 1 {
            bad.push(format!(
                "{fx}: change+rotate -> v{} epoch {}",
                ver(&c),
                c.key_epoch()
            ));
        }
        // change only
        let mut d = open_b(&fixture(fx)).unwrap();
        d.change_password(&pw(P), &pw("new pass 1222"), KdfParams::for_tests(), M)
            .unwrap();
        if ver(&d) != start {
            bad.push(format!(
                "{fx}: change_password moved the version to {}",
                ver(&d)
            ));
        }
        // the rotated v5 file carries ids on every value
        if want == 5 {
            let bytes = a.serialize();
            let o = indep::open_file(&bytes, P);
            for (_, _, plain) in &o.items {
                for f in arr(plain, "fields") {
                    if get(&f, "rev").is_none() {
                        bad.push(format!("{fx}: a field without rev after the rotation to 5"));
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// h22_c06..c07: nothing shows an id
// ---------------------------------------------------------------------------------------------

/// 02 `Rev`: "`Debug` redacted, no `Display`"; "a derived one is a hash of a secret value, so it
/// is never shown, logged or exported"; 02 "`Item` ... implement `Debug` manually and redact
/// `fields`".
#[test]
fn h22_c06_debug_output_shows_no_value_id() {
    let mut v = V::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4());
    let d = v.device_id();
    let mut it = Item::new("dbg", d, M);
    it.fields.push(Field::new(
        "password",
        FieldKind::Password,
        pw("dbg-secret-1"),
        M,
    ));
    let id = v.try_insert(it, M).unwrap();
    let fid = v.get(id).unwrap().fields[0].id;
    v.set_field(id, fid, pw("dbg-secret-2"), M + 1).unwrap();
    let bytes = v.serialize();
    let ids = revs_in(&bytes);
    assert!(ids.len() >= 2, "ids in the file");
    let it = v.get(id).unwrap();
    let mut texts = vec![
        format!("{:?}", it),
        format!("{:?}", it.fields[0]),
        format!("{:?}", it.history),
        format!("{:?}", it.fields[0].rev),
        format!("{:?}", it.fields[0].prior),
        format!("{:#?}", it),
    ];
    let r = Rev::from_bytes([0xAB; 16]);
    texts.push(format!("{r:?}"));
    let mut bad = vec![];
    for (k, s) in texts.iter().enumerate() {
        if shows(s, &ids) {
            bad.push(format!("debug text #{k} shows a value id"));
        }
        if s.contains("dbg-secret") {
            bad.push(format!("debug text #{k} shows a value"));
        }
    }
    if shows(&texts[6], &[vec![0xAB; 16]]) || texts[6].contains("171") {
        bad.push("Rev debug shows its bytes".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §7: format 5 refusals are `Malformed` and "Their fixed texts hold at most the item id,
/// never a value id or a value, and nothing is changed": an insert of a held id, a deletion of the
/// current value, an unknown entry.
#[test]
fn h22_c07_refusal_texts_hold_no_value_id_or_value() {
    let mut v = V::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4());
    let d = v.device_id();
    let mut it = Item::new("t", d, M);
    it.fields.push(Field::new(
        "password",
        FieldKind::Password,
        pw("cur-secret-9"),
        M,
    ));
    let id = v.try_insert(it.clone(), M).unwrap();
    let fid = v.get(id).unwrap().fields[0].id;
    v.set_field(id, fid, pw("cur-secret-10"), M + 1).unwrap();
    let ids = revs_in(&v.serialize());
    let before = snap_vault(&v);
    let mut bad = vec![];
    // a held id
    let mut again = v.get(id).unwrap().clone();
    again.title = "other".into();
    match v.try_insert(again, M + 2) {
        Err(VaultError::Malformed(s)) => {
            if shows(&s, &ids) || s.contains("cur-secret") {
                bad.push("insert refusal shows an id or value".into());
            }
        }
        other => bad.push(format!("insert of a held id: {:?}", other.map(|_| ()))),
    }
    // the current value: build an entry that is the current value (field id, rev, value)
    let cur = v.get(id).unwrap().fields[0].clone();
    let cur_rev = cur.rev.clone().unwrap();
    match v.remove_history_entry_by_rev(id, &cur_rev, M + 3) {
        Err(VaultError::Malformed(s)) => {
            if shows(&s, &ids) || s.contains("cur-secret") {
                bad.push("current-value refusal shows an id or value".into());
            }
        }
        other => bad.push(format!("deleting the current value's id: {other:?}")),
    }
    // an unknown entry
    match v.remove_history_entry_by_rev(id, &Rev::from_bytes([0x5A; 16]), M + 4) {
        Err(VaultError::Malformed(s)) => {
            if shows(&s, &ids) || shows(&s, &[vec![0x5A; 16]]) || s.contains("cur-secret") {
                bad.push("unknown-entry refusal shows an id or value".into());
            }
        }
        other => bad.push(format!("unknown entry: {other:?}")),
    }
    if snap_vault(&v) != before {
        bad.push("a refusal changed the vault".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// h22_c08: a hostile version 5 file (sealed under the real key: only a key holder can write it)
// ---------------------------------------------------------------------------------------------

fn item5(fields: Vec<Value>, history: Vec<Value>, markers: Vec<Value>) -> Value {
    let mut p = with(
        item_plain("h5", [7; 16], fields),
        "history",
        Value::Array(history),
    );
    if !markers.is_empty() {
        set(&mut p, "removed_history_ids", Value::Array(markers));
    }
    p
}
fn f5(fid: [u8; 16], value: &str, ma: u64, rev: Option<Value>, prior: Option<Vec<Value>>) -> Value {
    let mut f = field_v(Some(fid), "password", "password", value, ma);
    if let Some(r) = rev {
        set(&mut f, "rev", r);
    }
    if let Some(p) = prior {
        set(&mut f, "prior", Value::Array(p));
    }
    f
}
fn marker(rev: &[u8], at: u64) -> Value {
    map(vec![("rev", by(rev)), ("removed_at", i(at))])
}
fn pair(rev: &[u8], at: u64) -> Value {
    Value::Array(vec![by(rev), i(at)])
}

/// 01 §4 `rev` "required in version 5"; design Revision 4 "A version 5 field or entry without
/// `rev` is `Malformed`"; 01 §7 texts "never a value id".
#[test]
fn h22_c08a_a_value_without_or_with_a_bad_id_is_malformed() {
    let (item, fid) = (uid(), uid());
    let good = by(&uid());
    let cases: Vec<(&str, Value)> = vec![
        (
            "field without rev",
            item5(vec![f5(fid, "a", M, None, None)], vec![], vec![]),
        ),
        (
            "entry without rev",
            item5(
                vec![f5(fid, "a", M, Some(good.clone()), None)],
                vec![hentry("old", M - 1, Some(fid), None)],
                vec![],
            ),
        ),
        (
            "rev of 15 bytes",
            item5(
                vec![f5(fid, "a", M, Some(by(&[3u8; 15])), None)],
                vec![],
                vec![],
            ),
        ),
        (
            "rev as text",
            item5(
                vec![f5(fid, "a", M, Some(t("0123456789abcdef")), None)],
                vec![],
                vec![],
            ),
        ),
        (
            "prior pair of 3 elements",
            item5(
                vec![f5(
                    fid,
                    "a",
                    M,
                    Some(good.clone()),
                    Some(vec![Value::Array(vec![by(&uid()), i(1), i(2)])]),
                )],
                vec![],
                vec![],
            ),
        ),
        (
            "marker without removed_at",
            item5(
                vec![f5(fid, "a", M, Some(good.clone()), None)],
                vec![],
                vec![map(vec![("rev", by(&uid()))])],
            ),
        ),
    ];
    let mut bad = vec![];
    for (name, plain) in cases {
        let b = file(5, &[(item, M, plain)]);
        match open_b(&b) {
            Err(VaultError::Malformed(s)) => {
                if s.contains("0123456789abcdef") || s.contains("030303") {
                    bad.push(format!("{name}: Malformed text quotes the id"));
                }
            }
            Err(e) => bad.push(format!("{name}: {e:?} (want Malformed)")),
            Ok(_) => bad.push(format!("{name}: accepted")),
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §9 "Version 5": "Every version 5 read brings each item to a normal form, which clamps and
/// drops without refusing: `replaced_at`, `prior` stamps and `removed_at` are clamped to their
/// item's or field's stamp; an entry under a marker of its item is dropped ...; the lists are put
/// in order and cut (§4)"; 01 §4 `prior` "one pair per rev, never its own, newest first, at most
/// 32, stamps ≤ the field's `modified_at`"; history "ten per field ... one entry per `rev`;
/// `replaced_at` ≤ the item's `modified_at`"; markers "one per `rev`".
#[test]
fn h22_c08b_the_read_normal_form_of_a_hostile_file() {
    let (item, fid) = (uid(), uid());
    let own = uid();
    let dup = uid();
    let marked = uid();
    let mut prior: Vec<Value> = (0..100u64)
        .map(|k| pair(&uid(), M - 1000 + k * 30))
        .collect();
    prior.push(pair(&own, M - 3)); // its own rev
    prior.push(pair(&dup, M - 7));
    prior.push(pair(&dup, M - 9));
    prior.push(pair(&uid(), u64::MAX));
    let mut history: Vec<Value> = (0..40u64)
        .map(|k| hentry(&format!("old{k}"), M - 500 + k, Some(fid), Some(by(&uid()))))
        .collect();
    history.push(hentry("huge", u64::MAX, Some(fid), Some(by(&uid()))));
    history.push(hentry("twin-a", M - 2, Some(fid), Some(by(&dup))));
    history.push(hentry("twin-b", M - 4, Some(fid), Some(by(&dup))));
    history.push(hentry("gone", M - 1, Some(fid), Some(by(&marked))));
    let markers = vec![
        marker(&marked, M - 1),
        marker(&uid(), u64::MAX),
        marker(&marked, M - 2),
    ];
    let plain = item5(
        vec![f5(fid, "cur", M, Some(by(&own)), Some(prior))],
        history,
        markers,
    );
    let b = file(5, &[(item, M, plain)]);
    let t0 = Instant::now();
    let v = open_b(&b).expect("01 §9: a v5 file breaking the invariants is clamped, not refused");
    let it = v.get(Uuid::from_bytes(item)).unwrap();
    let f = &it.fields[0];
    let mut bad = vec![];
    if f.prior.len() > 32 {
        bad.push(format!("prior holds {} pairs (cap 32)", f.prior.len()));
    }
    if f.prior.iter().any(|(_, s)| *s > f.modified_at) {
        bad.push("a prior stamp above the field's modified_at".into());
    }
    if f.prior.iter().any(|(r, _)| Some(r) == f.rev.as_ref()) {
        bad.push("prior holds the field's own rev".into());
    }
    let mut seen = std::collections::HashSet::new();
    for (r, _) in &f.prior {
        if !seen.insert(r.clone()) {
            bad.push("prior holds a rev twice".into());
            break;
        }
    }
    if it.history.iter().any(|h| h.replaced_at > it.modified_at) {
        bad.push("a history entry stamped after the item".into());
    }
    let per_field = it
        .history
        .iter()
        .filter(|h| h.field_id == Some(Uuid::from_bytes(fid)))
        .count();
    if per_field > 10 {
        bad.push(format!(
            "{per_field} entries kept for one field (ten per field)"
        ));
    }
    let dups = it
        .history
        .iter()
        .filter(|h| {
            h.rev
                .as_ref()
                .map(|r| r == &Rev::from_bytes(dup))
                .unwrap_or(false)
        })
        .count();
    if dups > 1 {
        bad.push("two entries with one rev".into());
    }
    if it.history.iter().any(|h| h.value.expose_secret() == "gone") {
        bad.push("an entry under a marker of its item survived the read".into());
    }
    if it
        .removed_history_ids
        .iter()
        .any(|m| m.removed_at > it.modified_at)
    {
        bad.push("a marker stamped after the item".into());
    }
    if it
        .removed_history_ids
        .iter()
        .filter(|m| m.rev == Rev::from_bytes(marked))
        .count()
        > 1
    {
        bad.push("two markers with one rev".into());
    }
    // the normal form must be stable: serialise, re-read, same
    let again = open_b(&v.serialize()).expect("normalised file re-opens");
    if snap_vault(&again) != snap_vault(&v) {
        bad.push("normal form not stable across a save".into());
    }
    let ms = t0.elapsed().as_millis();
    assert!(bad.is_empty(), "{bad:#?} (read took {ms} ms)");
}

/// 01 §4: history ten per field and the markers cap "only during a merge"; design Revision 4
/// "The id-marker cap is never applied on read or on write". Cost of the read normal form on a
/// large authenticated item (a key holder's file): it must stay well inside the time a user waits
/// for an unlock. Reported, with the size, as a measurement.
#[test]
fn h22_c08c_normal_form_cost_on_a_large_item() {
    let (item, fid) = (uid(), uid());
    let n = 20_000u64;
    let history: Vec<Value> = (0..n)
        .map(|k| hentry("v", M - n + k, Some(fid), Some(by(&uid()))))
        .collect();
    let markers: Vec<Value> = (0..n).map(|k| marker(&uid(), M - n + k)).collect();
    let plain = item5(
        vec![f5(fid, "cur", M, Some(by(&uid())), None)],
        history,
        markers,
    );
    let b = file(5, &[(item, M, plain)]);
    let t0 = Instant::now();
    let v = open_b(&b).unwrap();
    let ms = t0.elapsed().as_millis();
    let it = v.get(Uuid::from_bytes(item)).unwrap();
    eprintln!(
        "INFO h22_c08c: {} KiB file, {n} entries + {n} markers: unlock {ms} ms, kept {} entries and {} markers",
        b.len() / 1024,
        it.history.len(),
        it.removed_history_ids.len()
    );
    assert_eq!(
        it.removed_history_ids.len() as u64,
        n,
        "markers are not capped on read"
    );
    assert!(
        ms < 5_000,
        "read normal form took {ms} ms for {n} entries and markers"
    );
}

// ---------------------------------------------------------------------------------------------
// h22_c09: names a version 4 file carries as unknown keys that are known at 5
// ---------------------------------------------------------------------------------------------

/// 01 §4: field `rev` "Below 5 the name is an ordinary unknown key"; 01 §9 readers "preserve
/// unknown keys they read" (Field and ItemPlain keep extras); 01 §9 "Version 5": `upgrade_format`
/// "gives every existing value and entry a DERIVED id"; 01 §1 "An accepted file therefore always
/// re-parses after this build writes it". A version 4 file (written by a key holder) whose field
/// carries `rev` and `prior` and whose item carries `removed_history_ids` as unknown keys.
#[test]
fn h22_c09_v4_unknown_keys_named_like_format_5_keys() {
    let (item, fpw) = (uid(), uid());
    let planted = uid();
    let hrev = uid();
    let mut f = field_v(Some(fpw), "password", "password", "pw-now", M);
    set(&mut f, "rev", by(&planted));
    set(&mut f, "prior", Value::Array(vec![pair(&uid(), M - 1)]));
    let mut plain = with(
        item_plain("x4", [7; 16], vec![f]),
        "history",
        Value::Array(vec![hentry("pw-old", M - 10, Some(fpw), None)]),
    );
    // a marker naming the derived id of the history entry
    let derived_h = dh(&fpw, M - 10, "pw-old");
    set(
        &mut plain,
        "removed_history_ids",
        Value::Array(vec![marker(&derived_h, M - 5), marker(&hrev, M - 6)]),
    );
    let base = empty_base(4);
    let b = build_file(base.0, &base.1, &base.2, &[(item, M, plain)]);
    let mut bad = vec![];
    let v4 = match open_b(&b) {
        Ok(v) => v,
        Err(e) => {
            panic!("01 §4: at 4 `rev` is an ordinary unknown key, but the file is refused: {e:?}")
        }
    };
    // (a) a plain save at 4 keeps the keys and re-opens
    let s4 = v4.serialize();
    match open_b(&s4) {
        Ok(r) => {
            let it = r.get(Uuid::from_bytes(item)).unwrap();
            if it.fields[0].extras.is_empty() {
                bad.push("(a) the field's unknown keys were not preserved at 4".into());
            }
            if it.history.len() != 1 {
                bad.push(format!(
                    "(a) at 4 the history holds {} entries",
                    it.history.len()
                ));
            }
        }
        Err(e) => bad.push(format!("(a) save at 4 does not re-open: {e:?}")),
    }
    // (b) the upgrade derives the id and writes a file that re-opens
    let mut up = open_b(&b).unwrap();
    up.upgrade_format(&pw(P), M).unwrap();
    let s5 = up.serialize();
    match open_b(&s5) {
        Err(e) => bad.push(format!("(b) the upgraded file does not re-open: {e:?}")),
        Ok(r) => {
            let it = r.get(Uuid::from_bytes(item)).unwrap();
            let o = indep::open_file(&s5, P);
            let fv = &arr(&o.items[0].2, "fields")[0];
            if get(fv, "rev").map(bytes_of) != Some(dv(&fpw, "pw-now")) {
                bad.push("(b) the upgraded field's rev is not the derived id (the planted key was taken?)".into());
            }
            if it.history.len() != 1 {
                bad.push(format!(
                    "(b) after the upgrade the history holds {} entries: an unknown key of the v4 item acted as a deletion marker",
                    it.history.len()
                ));
            }
            if !it.removed_history_ids.is_empty() {
                bad.push(format!(
                    "(b) {} markers after the upgrade came from a v4 unknown key",
                    it.removed_history_ids.len()
                ));
            }
        }
    }
    // (c) a v5 vault merging the same file as a peer at 4
    let mut five = open_b(&b).unwrap();
    five.upgrade_format(&pw(P), M).unwrap();
    let peer = open_b(&b).unwrap();
    match five.merge_from(&peer) {
        Ok(_) => match open_b(&five.serialize()) {
            Ok(r) => {
                if r.get(Uuid::from_bytes(item)).unwrap().history.len() != 1 {
                    bad.push("(c) the merge with the v4 peer lost the history entry".into());
                }
            }
            Err(e) => bad.push(format!("(c) merged file does not re-open: {e:?}")),
        },
        Err(e) => bad.push(format!("(c) merge refused: {e:?}")),
    }
    // (d) a v4 vault merging a v5 peer adopts 5 "as upgrade_format would"
    let mut four = open_b(&b).unwrap();
    let mut peer5 = open_b(&b).unwrap();
    peer5.upgrade_format(&pw(P), M).unwrap();
    let peer5 = open_b(&peer5.serialize()).unwrap();
    match four.merge_from(&peer5) {
        Ok(_) => match open_b(&four.serialize()) {
            Ok(r) => {
                if ver(&r) != 5 {
                    bad.push("(d) not at 5 after merging a v5 peer".into());
                }
            }
            Err(e) => bad.push(format!("(d) merged file does not re-open: {e:?}")),
        },
        Err(e) => bad.push(format!("(d) merge refused: {e:?}")),
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// h22_c10..c13: write rules and importers by version
// ---------------------------------------------------------------------------------------------

/// 01 §9 "Version 5": "a file below 5 keeps its payload shape (no id)"; 02 `rev` "None below 5";
/// `remove_history_entry_by_rev` "`Malformed` for ... an unknown entry (every call below 5)";
/// `is_current_value` "Always false below format 5".
#[test]
fn h22_c10_below_5_nothing_carries_an_id() {
    let mut v = v4_vault(Uuid::new_v4());
    let d = v.device_id();
    let mut it = Item::new("four", d, M);
    it.fields
        .push(Field::new("password", FieldKind::Password, pw("a1"), M));
    let id = v.try_insert(it, M).unwrap();
    let fid = v.get(id).unwrap().fields[0].id;
    v.set_field(id, fid, pw("a2"), M + 1).unwrap();
    v.set_field(id, fid, pw("a3"), M + 2).unwrap();
    let mut bad = vec![];
    let b = v.serialize();
    if version_of(&b) != 4 {
        bad.push(format!("a save at 4 wrote version {}", version_of(&b)));
    }
    if !revs_in(&b).is_empty() {
        bad.push("a v4 file carries ids".into());
    }
    let it = v.get(id).unwrap().clone();
    if it.history.iter().any(|h| it.is_current_value(h)) {
        bad.push("is_current_value true below 5".into());
    }
    let r = v.remove_history_entry_by_rev(id, &Rev::from_bytes([1; 16]), M + 3);
    if !matches!(r, Err(VaultError::Malformed(_))) {
        bad.push(format!("remove_history_entry_by_rev below 5: {r:?}"));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

fn pux_with(details: &str, tags_json: &str) -> Vec<u8> {
    use std::io::Write;
    let item = format!(
        r#"{{"uuid":"u1","createdAt":1600000000,"updatedAt":1700000000,"state":"active","categoryUuid":"001","details":{details},"overview":{{"title":"pux","url":"","tags":{tags_json}}}}}"#
    );
    let data = format!(r#"{{"accounts":[{{"vaults":[{{"items":[{item}]}}]}}]}}"#);
    let mut buf = std::io::Cursor::new(Vec::new());
    let mut z = zip::ZipWriter::new(&mut buf);
    z.start_file("export.data", zip::write::SimpleFileOptions::default())
        .unwrap();
    z.write_all(data.as_bytes()).unwrap();
    z.finish().unwrap();
    buf.into_inner()
}
const PUX_LOGIN: &str = r#"{"loginFields":[{"value":"me","name":"username","fieldType":"T","designation":"username"},{"value":"pux-now","name":"password","fieldType":"P","designation":"password"}],"passwordHistory":[{"value":"pux-h1","time":1650000000},{"value":"pux-h2","time":1650000001},{"value":"pux-h3","time":1650000001}]}"#;

/// Design §7 "importers: imported fields and history get fresh ids"; 02 "Importers and
/// `export_csv` know no id: an imported item gets its ids from `insert`"; design §2 "new ids are
/// random v4 UUIDs from `OsRng`" (so not the derived forms); at 4 nothing gets one.
#[test]
fn h22_c11_imports_at_5_get_fresh_random_ids_and_at_4_none() {
    let csv = b"title,username,password,url,notes,totp\nSite,me,csv-pass-1,https://a.example,n,\nSite2,me2,csv-pass-2,,,\n";
    let mut bad = vec![];
    for at5 in [true, false] {
        let mut v = if at5 {
            V::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4())
        } else {
            v4_vault(Uuid::new_v4())
        };
        let d = v.device_id();
        let mut items = import_csv(csv, &CsvMapping::default(), d, M).unwrap();
        items.extend(import_1pux(&pux_with(PUX_LOGIN, "[]"), d, M).unwrap());
        for it in items {
            v.try_insert(it, M).unwrap();
        }
        let b = v.serialize();
        let ids = revs_in(&b);
        let o = indep::open_file(&b, P);
        if !at5 {
            if !ids.is_empty() || version_of(&b) != 4 {
                bad.push(format!(
                    "at 4: {} ids, version {}",
                    ids.len(),
                    version_of(&b)
                ));
            }
            continue;
        }
        let mut uniq = std::collections::HashSet::new();
        for (item, _, plain) in &o.items {
            let item: [u8; 16] = item.clone().try_into().unwrap();
            for f in arr(plain, "fields") {
                let fid = b16(get(&f, "id").unwrap());
                let val = get(&f, "value").unwrap().as_text().unwrap().to_string();
                match get(&f, "rev") {
                    None => bad.push("imported field without rev".into()),
                    Some(r) => {
                        let r = bytes_of(r);
                        if r == dv(&fid, &val) {
                            bad.push("imported field carries the derived (pre-upgrade) id".into());
                        }
                        if r[6] >> 4 != 4 {
                            bad.push("imported field id is not a v4 UUID".into());
                        }
                        uniq.insert(r);
                    }
                }
            }
            for h in arr(plain, "history") {
                let val = get(&h, "value").unwrap().as_text().unwrap().to_string();
                let at = u64_of(get(&h, "replaced_at").unwrap());
                match get(&h, "rev") {
                    None => bad.push("imported history entry without rev".into()),
                    Some(r) => {
                        let r = bytes_of(r);
                        let ns = get(&h, "field_id").map(b16).unwrap_or(item);
                        if r == dh(&ns, at, &val) {
                            bad.push("imported entry carries the derived id".into());
                        }
                        uniq.insert(r);
                    }
                }
            }
        }
        if uniq.len() != ids.len() {
            bad.push(format!("{} ids, {} distinct", ids.len(), uniq.len()));
        }
        if !o
            .items
            .iter()
            .any(|(_, _, p)| !arr(p, "history").is_empty())
        {
            bad.push("the 1PUX password history was not imported".into());
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 import: "an imported tag longer than 256 bytes as written in the source
/// (`MAX_IMPORTED_TAG_LEN`, padding included) is dropped, not cut: it is neither copied nor
/// charged and counts as one element toward the tag cap" (security review 2026-12-11 M-10, in the
/// commits since the last hunt).
#[test]
fn h22_c12_imported_tag_limit_counts_padding() {
    let t256 = "a".repeat(256);
    let t257 = "b".repeat(257);
    let padded = format!("  {}  ", "c".repeat(253)); // 257 bytes as written, 253 trimmed
    let tags = format!(r#"["{t256}","{t257}","{padded}","short"]"#);
    let items = import_1pux(&pux_with(PUX_LOGIN, &tags), Uuid::new_v4(), M).unwrap();
    let it = &items[0];
    let mut bad: Vec<String> = vec![];
    let has = |p: &dyn Fn(&str) -> bool| it.tags.iter().any(|t| p(t));
    if !has(&|t| t == t256) {
        bad.push("a 256-byte tag was dropped".into());
    }
    if has(&|t| t.starts_with('b')) {
        bad.push("a 257-byte tag was kept (or cut)".into());
    }
    if has(&|t| t.contains("ccc")) {
        bad.push("a tag of 257 bytes as written (253 trimmed) was kept".into());
    }
    if !has(&|t| t == "short") {
        bad.push("a short tag was dropped".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 `clear_history` "at 5 marks every entry but a current value"; `remove_history_entry` (by
/// stamp) "at 5 deletes every deletable entry at that stamp and refuses only when the current
/// value is all there is"; `purge_tombstones_older_than` "at format 5 also drops id markers ...
/// with `removed_at < cutoff`".
#[test]
fn h22_c13_clear_remove_and_purge_at_5() {
    let mut v = V::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4());
    let d = v.device_id();
    let mut it = Item::new("t", d, M);
    it.fields
        .push(Field::new("pw", FieldKind::Password, pw("v1"), M));
    it.fields
        .push(Field::new("pin", FieldKind::Pin, pw("p1"), M));
    let id = v.try_insert(it, M).unwrap();
    let (fa, fb) = {
        let i = v.get(id).unwrap();
        (i.fields[0].id, i.fields[1].id)
    };
    for k in 2..6u64 {
        v.set_field(id, fa, pw(&format!("v{k}")), M + k * 10)
            .unwrap();
    }
    // two fields changed in one update: two entries share a stamp
    v.update(id, M + 100, |i| {
        i.fields[0].value = pw("v9");
        i.fields[1].value = pw("p9");
    })
    .unwrap();
    let mut bad = vec![];
    let stamp = v
        .get(id)
        .unwrap()
        .history
        .iter()
        .map(|h| h.replaced_at)
        .max()
        .unwrap();
    let at_stamp = v
        .get(id)
        .unwrap()
        .history
        .iter()
        .filter(|h| h.replaced_at == stamp)
        .count();
    if at_stamp != 2 {
        bad.push(format!("{at_stamp} entries at the shared stamp (want 2)"));
    }
    v.remove_history_entry(id, stamp, M + 200).unwrap();
    if v.get(id)
        .unwrap()
        .history
        .iter()
        .any(|h| h.replaced_at == stamp)
    {
        bad.push("remove_history_entry left an entry at its stamp".into());
    }
    let left = v.get(id).unwrap().history.len();
    v.clear_history(id, M + 300).unwrap();
    let after = v.get(id).unwrap().clone();
    if after.history.iter().any(|h| !after.is_current_value(h)) {
        bad.push("clear_history left a past value".into());
    }
    if after.removed_history_ids.len() < left {
        bad.push(format!(
            "clear_history wrote {} markers for {left} entries",
            after.removed_history_ids.len()
        ));
    }
    let _ = fb;
    // purge
    let n = v.purge_tombstones_older_than(M + 250);
    let _ = n;
    let it = v.get(id).unwrap();
    if it
        .removed_history_ids
        .iter()
        .any(|m| m.removed_at < M + 250)
    {
        bad.push("purge kept a marker older than the cutoff".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// h22_c14: corruption sweeps over the version 5 fixtures
// ---------------------------------------------------------------------------------------------

/// 01 §1 parser rejections; 02 guarantee 4 and 01 §4 "Version 3/4": every plaintext byte is bound
/// except the encoding form and the record order. Every cut of each v5 fixture is an error and
/// never a panic; seeded single-bit flips never panic, and one that opens is reported.
#[test]
fn h22_c14_cut_and_flip_sweeps_over_v5_fixtures() {
    use rand::{Rng, SeedableRng};
    let mut bad = vec![];
    let mut opened_flips = vec![];
    for fx in ["v5-basic.vault", "v5-history.vault", "v5-meta.vault"] {
        let b = fixture(fx);
        open_b(&b).unwrap_or_else(|e| panic!("{fx} opens: {e:?}"));
        for cut in 0..b.len() {
            let part = b[..cut].to_vec();
            let r = std::panic::catch_unwind(move || match LockedVault::parse(&part) {
                Ok(l) => l.unlock(&pw(P)).map(|_| ()),
                Err(e) => Err(e),
            });
            match r {
                Err(_) => bad.push(format!("{fx}: panic at cut {cut}")),
                Ok(Ok(())) => bad.push(format!("{fx}: cut at {cut} opens")),
                Ok(Err(_)) => {}
            }
        }
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x1222 + b.len() as u64);
        for _ in 0..600 {
            let mut f = b.clone();
            let pos = rng.gen_range(0..f.len());
            let bit = rng.gen_range(0..8);
            f[pos] ^= 1 << bit;
            let r = std::panic::catch_unwind(move || match LockedVault::parse(&f) {
                Ok(l) => l.unlock(&pw(P)).map(|_| ()),
                Err(e) => Err(e),
            });
            match r {
                Err(_) => bad.push(format!("{fx}: panic at flip {pos}:{bit}")),
                Ok(Ok(())) => opened_flips.push(format!("{fx}@{pos}:{bit}")),
                Ok(Err(_)) => {}
            }
        }
    }
    if !opened_flips.is_empty() {
        eprintln!("INFO h22_c14: flips that still open: {opened_flips:?}");
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §2 KDF acceptance range "The parser rejects anything outside as `Malformed` before any
/// Argon2 run" — at version 5 too.
#[test]
fn h22_c15_hostile_kdf_parameters_at_5() {
    let b = fixture("v5-basic.vault");
    let mut bad = vec![];
    for (k, val) in [
        ("m_cost", u64::from(u32::MAX)),
        ("m_cost", 1_048_577),
        ("t_cost", 17),
        ("p_cost", 65),
        ("m_cost", 7),
        ("t_cost", 0),
    ] {
        let mut raw = split(&b);
        let kdf = get_mut(&mut raw.header, "kdf").unwrap();
        set(kdf, k, i(val));
        let f = join(raw.version, &canon(raw.header.clone()), &raw.body);
        let t0 = Instant::now();
        let r = LockedVault::parse(&f).and_then(|l| l.unlock(&pw(P)).map(|_| ()));
        let ms = t0.elapsed().as_millis();
        if !matches!(r, Err(VaultError::Malformed(_))) {
            bad.push(format!("{k}={val}: {r:?}"));
        }
        if ms > 1000 {
            bad.push(format!("{k}={val}: took {ms} ms"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// h22_m*: merges in a mixed fleet
// ---------------------------------------------------------------------------------------------

/// 01 §9 "Version 5": "Two copies below 5 merge by the rules of their versions, frozen; as soon as
/// either copy is at 5 the format 5 rules apply and the result is at 5"; "an unlock never
/// upgrades". A device that keeps writing version 4 files for a long time (an older build): its
/// files reach an upgraded device over and over. A history entry deleted at 5 stays deleted, every
/// edit from either side survives, the upgraded side stays at 5 and repeated merges settle.
#[test]
fn h22_m01_long_lived_v4_device_against_an_upgraded_one() {
    let d_old = Uuid::new_v4();
    let mut old = v4_vault(d_old); // stays at 4 throughout
    let id = {
        let mut it = Item::new("shared", d_old, M);
        it.fields
            .push(Field::new("password", FieldKind::Password, pw("s1"), M));
        it.fields
            .push(Field::new("note", FieldKind::Text, pw("n1"), M));
        old.try_insert(it, M).unwrap()
    };
    let (fpw, fnote) = {
        let i = old.get(id).unwrap();
        (i.fields[0].id, i.fields[1].id)
    };
    old.set_field(id, fpw, pw("s2"), M + 10).unwrap();
    old.set_field(id, fpw, pw("s3"), M + 20).unwrap();
    // the new device starts from the old device's file and upgrades at a password unlock
    let mut new = open_b(&old.serialize()).unwrap();
    new.set_device_id(Uuid::new_v4());
    new.upgrade_format(&pw(P), M + 30).unwrap();
    // the user deletes "s1" from the history at 5
    let s1 = new
        .get(id)
        .unwrap()
        .history
        .iter()
        .find(|h| h.value.expose_secret() == "s1")
        .cloned()
        .unwrap();
    new.remove_history_entry_by_rev(id, s1.rev.as_ref().unwrap(), M + 40)
        .unwrap();
    let mut bad = vec![];
    for round in 0..6u64 {
        let base = M + 1000 * (round + 1);
        // the old device edits the note, adds an item, at 4
        old.set_field(id, fnote, pw(&format!("n-old-{round}")), base)
            .unwrap();
        old.try_insert(Item::new(format!("old-{round}"), d_old, base), base)
            .unwrap();
        // the new device edits the password and adds an item, at 5
        new.set_field(id, fpw, pw(&format!("s-new-{round}")), base + 1)
            .unwrap();
        let dn = new.device_id();
        new.try_insert(Item::new(format!("new-{round}"), dn, base + 1), base + 1)
            .unwrap();
        // the old file arrives (fresh from unlock, as callers pass it)
        let peer = open_b(&old.serialize()).unwrap();
        if let Err(e) = new.merge_from(&peer) {
            bad.push(format!("round {round}: merge refused {e:?}"));
            break;
        }
        // the same old file again changes nothing
        let again = new.merge_from(&open_b(&old.serialize()).unwrap()).unwrap();
        if again.changed() {
            bad.push(format!(
                "round {round}: a second merge of the same v4 file changed something: {again:?}"
            ));
        }
        if ver(&new) != 5 {
            bad.push(format!("round {round}: new device left 5"));
        }
        if ver(&old) != 4 {
            bad.push(format!("round {round}: old device left 4 without merging"));
        }
        let it = new.get(id).unwrap();
        if it.history.iter().any(|h| h.value.expose_secret() == "s1") {
            bad.push(format!(
                "round {round}: the value deleted at 5 came back from the v4 file"
            ));
        }
        let note = it
            .field_by_id(fnote)
            .unwrap()
            .value
            .expose_secret()
            .to_string();
        if note != format!("n-old-{round}") {
            bad.push(format!("round {round}: the old device's note edit lost"));
        }
        let cur = it
            .field_by_id(fpw)
            .unwrap()
            .value
            .expose_secret()
            .to_string();
        if cur != format!("s-new-{round}") {
            bad.push(format!(
                "round {round}: the new device's password edit lost"
            ));
        }
        let tl = titles(&new);
        if !tl.contains(&format!("old-{round}")) || !tl.contains(&format!("new-{round}")) {
            bad.push(format!("round {round}: an added item is missing"));
        }
    }
    // the file the upgraded device writes is at 5 and opens
    let out = new.serialize();
    if version_of(&out) != 5 || open_b(&out).is_err() {
        bad.push("final file".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// design §6 "Two Macs upgrading independently agree" and "up(S1) ⊔ up(S2) = up(S1) ⊔ S2 read as
/// format 4": three devices from one v4 state, two upgrade at different clocks, the third stays at
/// 4; every pairing converges to one item set, and the version ends at 5 everywhere a v5 copy was
/// merged.
#[test]
fn h22_m02_three_devices_two_upgrades_and_one_v4() {
    let d0 = Uuid::new_v4();
    let mut s = v4_vault(d0);
    let id = {
        let mut it = Item::new("t", d0, M);
        it.fields
            .push(Field::new("pw", FieldKind::Password, pw("a"), M));
        s.try_insert(it, M).unwrap()
    };
    let fid = s.get(id).unwrap().fields[0].id;
    s.set_field(id, fid, pw("b"), M + 1).unwrap();
    let st = s.serialize();
    let mut a = open_b(&st).unwrap();
    let mut b = open_b(&st).unwrap();
    let mut c = open_b(&st).unwrap();
    a.set_device_id(Uuid::new_v4());
    b.set_device_id(Uuid::new_v4());
    c.set_device_id(Uuid::new_v4());
    a.upgrade_format(&pw(P), M + 5).unwrap();
    b.upgrade_format(&pw(P), M + 900_000).unwrap();
    a.set_field(id, fid, pw("from-a"), M + 10).unwrap();
    c.set_field(id, fid, pw("from-c"), M + 11).unwrap(); // at 4
    b.try_insert(Item::new("b-item", Uuid::new_v4(), M + 12), M + 12)
        .unwrap();
    let mut devs = [a, b, c];
    for _round in 0..4 {
        for x in 0..3 {
            for y in 0..3 {
                if x == y {
                    continue;
                }
                let peer = open_b(&devs[y].serialize()).unwrap();
                devs[x].merge_from(&peer).unwrap();
            }
        }
    }
    let mut bad = vec![];
    let s0 = snap_content(&devs[0]);
    for (k, d) in devs.iter().enumerate() {
        if snap_content(d) != s0 {
            bad.push(format!("device {k} did not converge"));
        }
        if ver(d) != 5 {
            bad.push(format!("device {k} at {}", ver(d)));
        }
        let it = d.get(id).unwrap();
        let vals: Vec<String> = it
            .history
            .iter()
            .map(|h| h.value.expose_secret().to_string())
            .collect();
        let cur = it
            .field_by_id(fid)
            .unwrap()
            .value
            .expose_secret()
            .to_string();
        for want in ["a", "from-a", "from-c"] {
            if cur != want && !vals.contains(&want.to_string()) {
                bad.push(format!("device {k}: value {want} kept nowhere"));
            }
        }
    }
    // after convergence a further round changes nothing
    for x in 0..3 {
        let y = (x + 1) % 3;
        let peer = open_b(&devs[y].serialize()).unwrap();
        let r = devs[x].merge_from(&peer).unwrap();
        if r.changed() {
            bad.push(format!("device {x}: not quiet after convergence {r:?}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// h22_s*: vault-sync across versions (two handles, conflict copies, restore, rotation)
// ---------------------------------------------------------------------------------------------

fn add_item_with_attachment(s: &mut SyncedVault, title: &str, data: &[u8]) -> (Uuid, Uuid) {
    let n = now();
    let title = title.to_string();
    let id = s
        .edit(|v| {
            let d = v.device_id();
            let mut it = Item::new(title, d, n);
            it.fields
                .push(Field::new("password", FieldKind::Password, pw("att-pw"), n));
            v.try_insert(it, n).unwrap()
        })
        .unwrap();
    let aid = s
        .add_attachment(id, "a.bin", data, data.len() as u64, now())
        .unwrap();
    s.save().unwrap();
    (id, aid)
}
fn read_att(s: &SyncedVault, id: Uuid, aid: Uuid) -> Option<Vec<u8>> {
    use std::io::Read;
    let mut r = s.open_attachment(id, aid).ok()?;
    let mut out = vec![];
    r.read_to_end(&mut out).ok()?;
    Some(out)
}
fn blobs(pkg: &Path) -> Vec<String> {
    dev::ls(&pkg.join("attachments"))
        .into_iter()
        .filter(|n| n.ends_with(".bin"))
        .collect()
}

/// 01 §4 "attachment_version = 1 (constant, independent of the file's format_version, so a future
/// FORMAT_VERSION bump never invalidates existing blobs)"; 01 §9 "Version 5": attachments
/// "unchanged". An upgrade done through the session keeps every blob byte for byte and readable.
#[test]
fn h22_s01_attachments_survive_the_upgrade_unchanged() {
    let d = tempdir();
    let pkg = pkg_with(d.path(), "a.vault", &fixture("v4-empty.vault"));
    let mut s = sv(&pkg);
    let data: Vec<u8> = (0..2_500_000u32).map(|k| (k % 251) as u8).collect();
    let (id, aid) = add_item_with_attachment(&mut s, "att", &data);
    let before: Vec<(String, Vec<u8>)> = blobs(&pkg)
        .into_iter()
        .map(|n| {
            (
                n.clone(),
                std::fs::read(pkg.join("attachments").join(&n)).unwrap(),
            )
        })
        .collect();
    s.edit(|v| v.upgrade_format(&pw(P), now()))
        .unwrap()
        .unwrap();
    s.save().unwrap();
    let mut bad = vec![];
    if disk(&pkg).0 != 5 {
        bad.push("file not at 5".into());
    }
    for (n, b) in &before {
        if std::fs::read(pkg.join("attachments").join(n)).ok().as_ref() != Some(b) {
            bad.push(format!("blob {n} changed by the upgrade"));
        }
    }
    if read_att(&s, id, aid).as_deref() != Some(&data[..]) {
        bad.push("attachment unreadable after the upgrade".into());
    }
    let _ = s.lock();
    s.unlock(&pw(P)).unwrap();
    if read_att(&s, id, aid).as_deref() != Some(&data[..]) {
        bad.push("attachment unreadable after a re-unlock".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §1.2 rotate_key: re-seal every attachment, "delete the old blobs"; 01 §9 "A vault at 4
/// keeps its version through a key rotation; one below 4 lands on 5"; 01 §2 "ending at epoch 1".
/// For a v3, a v4 and a v5 session holding attachments.
#[test]
fn h22_s02_rotate_key_with_attachments_by_version() {
    let mut bad = vec![];
    for (fx, start) in [
        ("v3-basic.vault", 3u16),
        ("v4-empty.vault", 4),
        ("v5-basic.vault", 5),
    ] {
        let d = tempdir();
        let pkg = pkg_with(d.path(), "r.vault", &fixture(fx));
        // v5-basic carries an attachment reference without its blob: drop it from the item first
        let mut s = sv(&pkg);
        let refs: Vec<(Uuid, Uuid)> = s
            .vault()
            .unwrap()
            .attachment_refs()
            .map(|(i, r)| (i, r.id))
            .collect();
        for (i, a) in refs {
            s.remove_attachment(i, a, now()).unwrap();
        }
        let data = b"rotate me across versions".repeat(1000);
        let (id, aid) = add_item_with_attachment(&mut s, "rot", &data);
        let old_blobs = blobs(&pkg);
        let tag0 = s.vault().unwrap().local_state_tag();
        let e0 = s.vault().unwrap().key_epoch();
        let out = s.rotate_key(&pw(P), None, None, now(), &mut |_| {
            vault_sync::ResealControl::Continue
        });
        if out.is_err() {
            bad.push(format!("{fx}: rotate_key {out:?}"));
            continue;
        }
        let v = s.vault().unwrap();
        let want = if start < 4 { 5 } else { start };
        if ver(v) != want || v.key_epoch() != e0 + 1 {
            bad.push(format!(
                "{fx}: session v{} epoch {} (want v{want} epoch {})",
                ver(v),
                v.key_epoch(),
                e0 + 1
            ));
        }
        if disk(&pkg) != (want, e0 + 1) {
            bad.push(format!("{fx}: file {:?}", disk(&pkg)));
        }
        if v.local_state_tag() == tag0 {
            bad.push(format!("{fx}: key unchanged"));
        }
        let new_refs: Vec<Uuid> = v.attachment_refs().map(|(_, r)| r.id).collect();
        if new_refs.contains(&aid) || new_refs.len() != 1 {
            bad.push(format!(
                "{fx}: references after the rotation: {}",
                new_refs.len()
            ));
        }
        let naid = new_refs[0];
        if read_att(&s, id, naid).as_deref() != Some(&data[..]) {
            bad.push(format!("{fx}: re-sealed attachment unreadable"));
        }
        let now_blobs = blobs(&pkg);
        if old_blobs.iter().any(|b| now_blobs.contains(b)) {
            bad.push(format!("{fx}: an old blob was left"));
        }
        // a fresh handle with the password opens the rotated file and the attachment
        drop(s);
        let s2 = sv(&pkg);
        if read_att(&s2, id, naid).as_deref() != Some(&data[..]) {
            bad.push(format!("{fx}: attachment unreadable from a fresh handle"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6 step 4 (whole-package copies): "copy the attachment blobs the merged items will
/// reference that we lack"; since 2026-12-21 "the copy set is the merged vault's own references";
/// 6f724fe (bug hunt 2026-12-07 L1): a removed attachment's blob is not published again. Primary
/// at 5, sibling package at 4 holding an item with an attachment and an attachment we removed.
#[test]
fn h22_s03_sibling_package_at_4_into_a_primary_at_5_copies_only_merged_blobs() {
    let d = tempdir();
    let pkg = pkg_with(d.path(), "main.vault", &fixture("v4-empty.vault"));
    let mut s = sv(&pkg);
    let (keep_id, _) = add_item_with_attachment(&mut s, "keep", b"keep-blob");
    let (rm_id, rm_aid) = add_item_with_attachment(&mut s, "rm", b"removed-blob");
    let _ = s.lock();
    // the other device: a copy of the package at 4 that adds an attachment
    let other = d.path().join("main 2.vault");
    dev::copy_dir(&pkg, &other);
    let mut o = sv(&other);
    let (new_id, new_aid) = add_item_with_attachment(&mut o, "other", b"other-blob");
    let _ = keep_id;
    let _ = o.lock();
    drop(o);
    // this device upgrades and removes one attachment
    s.unlock(&pw(P)).unwrap();
    s.edit(|v| v.upgrade_format(&pw(P), now()))
        .unwrap()
        .unwrap();
    s.remove_attachment(rm_id, rm_aid, now()).unwrap();
    s.save().unwrap();
    let rm_blob = attachment::blob_file_name(rm_aid);
    // the removed blob is still in place locally (orphan grace); delete it to see whether the
    // sibling re-publishes it
    let _ = std::fs::remove_file(pkg.join("attachments").join(&rm_blob));
    s.start_watching().unwrap();
    s.simulate_signal_overflow_for_tests();
    let t0 = Instant::now();
    while t0.elapsed().as_secs() < 10 {
        while s.poll() > 0 {}
        if !other.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let mut bad = vec![];
    if other.exists() {
        bad.push(format!(
            "sibling package not absorbed: {:?}",
            dev::ls(&other)
        ));
    }
    s.save().unwrap();
    if disk(&pkg).0 != 5 {
        bad.push("primary left 5".into());
    }
    if read_att(&s, new_id, new_aid).as_deref() != Some(&b"other-blob"[..]) {
        bad.push("the sibling's attachment is not readable after absorption".into());
    }
    if pkg.join("attachments").join(&rm_blob).exists() {
        bad.push(
            "the removed attachment's blob was published again (bug hunt 2026-12-07 L1)".into(),
        );
    }
    if s.vault()
        .unwrap()
        .get(rm_id)
        .unwrap()
        .attachments
        .iter()
        .any(|r| r.id == rm_aid)
    {
        bad.push("the removed attachment came back from the v4 copy".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 "Key epoch" "Across format versions": a merge "is refused when the versions differ and
/// the vault at the newer one holds the lower epoch"; "every merge vault-sync makes goes through
/// one helper that then upgrades the vault at the older version in memory ... with the password
/// just entered, and merges once more, so the epoch, then the stamp, decides". Release note: such
/// a change "can be undone when another Mac upgrades" only for changes made on a Mac still on the
/// OLDER build; here both are this build. A session that rotated at 4 (stays 4, epoch 1) meets,
/// as the vault file, a plain upgrade of the pre-rotation state (5, epoch 0, old key) and
/// re-enters its password: the rotated key must stand.
#[test]
fn h22_s04_rotated_at_4_meets_a_stale_upgrade_as_the_file() {
    let d = tempdir();
    let pkg = pkg_with(d.path(), "k.vault", &fixture("v4-empty.vault"));
    let mut a = sv(&pkg);
    let n = now();
    a.edit(|v| {
        v.try_insert(Item::new("before", Uuid::nil(), n), n)
            .unwrap()
    })
    .unwrap();
    a.save().unwrap();
    let pre = std::fs::read(pkg.join("vault.bin")).unwrap();
    // the rotation at 4
    a.rotate_key(&pw(P), None, None, now(), &mut |_| {
        vault_sync::ResealControl::Continue
    })
    .unwrap();
    let rotated_tag = a.vault().unwrap().local_state_tag();
    assert_eq!(disk(&pkg), (4, 1), "rotation at 4 keeps 4 and counts");
    // the stale device: pre-rotation state, upgraded, one new item
    let mut stale = open_b(&pre).unwrap();
    stale.set_device_id(Uuid::new_v4());
    stale.upgrade_format(&pw(P), now()).unwrap();
    let n2 = now();
    stale
        .try_insert(Item::new("stale-item", Uuid::nil(), n2), n2)
        .unwrap();
    // the provider replaces the file with the stale upgrade
    std::fs::write(pkg.join(".tmp-deliver"), stale.serialize()).unwrap();
    std::fs::rename(pkg.join(".tmp-deliver"), pkg.join("vault.bin")).unwrap();
    a.start_watching().unwrap();
    a.simulate_signal_overflow_for_tests();
    while a.poll() > 0 {}
    // the user re-enters the password (the app's key-mismatch prompt calls unlock)
    let r = a.unlock(&pw(P));
    let mut bad = vec![];
    if let Err(e) = &r {
        bad.push(format!("re-entry: {e:?}"));
    }
    let _ = a.save();
    if let Some(v) = a.vault() {
        if v.local_state_tag() != rotated_tag {
            bad.push("the pre-rotation key came back into the session".into());
        }
        if v.key_epoch() != 1 || ver(v) != 5 {
            bad.push(format!("session v{} epoch {}", ver(v), v.key_epoch()));
        }
        let tl = titles(v);
        if !tl.contains(&"stale-item".to_string()) || !tl.contains(&"before".to_string()) {
            bad.push(format!("items after the merge: {tl:?}"));
        }
    } else {
        bad.push("session locked".into());
    }
    let (fv, fe) = disk(&pkg);
    if (fv, fe) != (5, 1) {
        bad.push(format!("file v{fv} epoch {fe}"));
    }
    if let Ok(l) = LockedVault::parse(&std::fs::read(pkg.join("vault.bin")).unwrap()) {
        if let Ok(v) = l.unlock(&pw(P)) {
            if v.local_state_tag() != rotated_tag {
                bad.push("the file on disk is sealed under the pre-rotation key".into());
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The same pair through a provider's per-file conflict copy (03 §6 step 2: "At a password
/// unlock ... the copies ... that our key does not open are opened with the password just
/// entered, and their merge may upgrade the older side with it"), driven by `vault sync` in the
/// CLI, which unlocks with the password. The rotated key must stand and the copy be absorbed.
/// Checked again 2026-12-22 (review W-b, owner decision "ask instead"): unchanged under the new
/// rule, since this copy's merge keeps the session's key, so plain `vault sync` still absorbs it.
#[test]
fn h22_s05_cli_sync_stale_upgrade_as_a_conflict_copy() {
    ensure_cli();
    let d = tempdir();
    let pkg = pkg_with(d.path(), "c.vault", &fixture("v4-empty.vault"));
    let (rc, out) = cli(
        &pkg,
        &[],
        &["add", "--title", "before", "--template", "note"],
    );
    assert_eq!(rc, 0, "add: {out}");
    let pre = std::fs::read(pkg.join("vault.bin")).unwrap();
    {
        let mut a = sv(&pkg);
        a.rotate_key(&pw(P), None, None, now(), &mut |_| {
            vault_sync::ResealControl::Continue
        })
        .unwrap();
    }
    let rotated = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    let rotated_tag = rotated.local_state_tag();
    let mut stale = open_b(&pre).unwrap();
    stale.set_device_id(Uuid::new_v4());
    stale.upgrade_format(&pw(P), now()).unwrap();
    let n = now();
    stale
        .try_insert(Item::new("stale-item", Uuid::nil(), n), n)
        .unwrap();
    std::fs::write(
        pkg.join("vault (other's conflicted copy 2026-12-22).bin"),
        stale.serialize(),
    )
    .unwrap();
    let (rc, out) = cli(&pkg, &[], &["sync"]);
    let mut bad: Vec<String> = vec![];
    let after = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    if after.local_state_tag() != rotated_tag {
        bad.push("the pre-rotation key came back through the copy".into());
    }
    let copy_left = dev::ls(&pkg).iter().any(|n| n.contains("conflicted copy"));
    eprintln!(
        "INFO h22_s05: vault sync rc={rc}, copy left={copy_left}, file v{} epoch {}, items {:?}; output: {}",
        ver(&after),
        after.key_epoch(),
        titles(&after),
        out.lines().take(4).collect::<Vec<_>>().join(" | ")
    );
    if rc == 0 && copy_left {
        bad.push("sync reported success but left the copy".into());
    }
    if !copy_left && !titles(&after).contains(&"stale-item".to_string()) {
        bad.push("the copy was deleted without its item being merged".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4 "Refused with nothing changed: ... a backup at format 5 into a vault below 5 (core's
/// `UnsupportedVersion(5)` ...; checked by vault-sync's `check_version` before any copy is
/// written". Exercised through `restore_from_with(.., ReplaceUnopenable)` too, where the file on
/// disk opens (so it is restamped, not replaced).
#[test]
fn h22_s06_v5_backup_into_v4_session_both_modes() {
    let mut bad = vec![];
    for mode in [
        vault_sync::RestoreMode::KeepUnopenable,
        vault_sync::RestoreMode::ReplaceUnopenable,
    ] {
        let d = tempdir();
        let pkg = pkg_with(d.path(), "b.vault", &fixture("v4-empty.vault"));
        let mut a = sv(&pkg);
        let n = now();
        a.edit(|v| v.try_insert(Item::new("x", Uuid::nil(), n), n).unwrap())
            .unwrap();
        a.save().unwrap();
        // a v5 snapshot of the same vault (same key) in the local backups folder
        let mut five = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
        five.upgrade_format(&pw(P), now()).unwrap();
        let bk = dev::bk(&pkg);
        let snap = bk.join("b-2026-12-21T10-00-00Z.vault.bin");
        std::fs::write(&snap, five.serialize()).unwrap();
        let before_files = dev::ls(&bk);
        let before_bin = std::fs::read(pkg.join("vault.bin")).unwrap();
        let r = a.restore_from_with(&snap, &pw(P), mode);
        if r.is_ok() {
            bad.push(format!(
                "{mode:?}: a v5 backup restored into a v4 session: {r:?}"
            ));
        }
        if dev::ls(&bk) != before_files {
            bad.push(format!(
                "{mode:?}: the backups folder changed: {:?}",
                dev::ls(&bk)
            ));
        }
        if std::fs::read(pkg.join("vault.bin")).unwrap() != before_bin {
            bad.push(format!("{mode:?}: vault.bin changed"));
        }
        if ver(a.vault().unwrap()) != 4 {
            bad.push(format!("{mode:?}: session left 4"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4: "a format 4 backup into a vault at 5 restores, the vault and its file staying at 5, by
/// the format 5 restore rules ...: the replaced value is recorded at the restore stamp under its
/// id and is the newest of its field". Here the backup is from BEFORE a key replacement (03 §4
/// `OtherKey`): "neither an attachment reference nor a record-level unknown key from under the
/// earlier key is brought back, while attachments re-sealed by the key replacement are kept".
#[test]
fn h22_s07_v4_backup_from_before_a_key_replacement_into_a_v5_session() {
    let d = tempdir();
    let pkg = pkg_with(d.path(), "o.vault", &fixture("v4-empty.vault"));
    let mut a = sv(&pkg);
    let (id, _aid) = add_item_with_attachment(&mut a, "acct", b"blob-1");
    let fid = a.vault().unwrap().get(id).unwrap().fields[0].id;
    let snap = a.backup_now().unwrap();
    assert_eq!(version_of(&std::fs::read(&snap).unwrap()), 4);
    // upgrade, change the password value, replace the key
    a.edit(|v| v.upgrade_format(&pw(P), now()))
        .unwrap()
        .unwrap();
    a.edit(|v| v.set_field(id, fid, pw("after-backup"), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    a.rotate_key(&pw(P), None, None, now(), &mut |_| {
        vault_sync::ResealControl::Continue
    })
    .unwrap();
    let mut bad = vec![];
    match a.restore_from(&snap, &pw(P)) {
        Ok(vault_sync::RestoreOutcome::Restamped {
            other_key, saved, ..
        }) => {
            if !other_key {
                bad.push("other_key false for a backup from before the key replacement".into());
            }
            if !saved {
                bad.push("not saved".into());
            }
        }
        other => bad.push(format!("restore: {other:?}")),
    }
    let v = a.vault().unwrap();
    if ver(v) != 5 || disk(&pkg).0 != 5 {
        bad.push(format!("session v{}, file v{}", ver(v), disk(&pkg).0));
    }
    let it = v.get(id).unwrap();
    let cur = it
        .field_by_id(fid)
        .unwrap()
        .value
        .expose_secret()
        .to_string();
    if cur != "att-pw" {
        bad.push("the backup's value was not restored".into());
    }
    let newest = it
        .history
        .iter()
        .filter(|h| h.field_id == Some(fid))
        .max_by_key(|h| (h.replaced_at, h.rev.clone()));
    if newest.map(|h| h.value.expose_secret() == "after-backup") != Some(true) {
        bad.push("the replaced value is not the newest entry of its field".into());
    }
    if it.attachments.len() != 1 {
        bad.push(format!(
            "{} attachment references after the OtherKey restore (want the re-sealed one only)",
            it.attachments.len()
        ));
    }
    for r in &it.attachments {
        if read_att(&a, id, r.id).as_deref() != Some(&b"blob-1"[..]) {
            bad.push("the kept attachment does not open".into());
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4 "First snapshot at unlock": it "fires only while this Mac holds no snapshot of the vault
/// that authenticates under the session's key"; "After a key replacement the earlier snapshots no
/// longer authenticate, so one snapshot under the new key is taken at the next unlock (intended)".
/// An upgrade keeps the key: snapshots taken at 4 still authenticate, so a CLI `upgrade` followed
/// by a read must not add a snapshot, and the v4 snapshot must still restore into the v5 file.
#[test]
fn h22_s08_cli_upgrade_keeps_v4_snapshots_authoritative() {
    ensure_cli();
    let d = tempdir();
    let pkg = pkg_with(d.path(), "u.vault", &fixture("v4-empty.vault"));
    let (rc, out) = cli(&pkg, &[], &["add", "--title", "one", "--template", "note"]);
    assert_eq!(rc, 0, "{out}");
    let bk = dev::bk(&pkg);
    let snaps = |bk: &Path| -> Vec<String> {
        dev::ls(bk)
            .into_iter()
            .filter(|n| !n.contains("unsaved") && !n.contains("damaged"))
            .collect()
    };
    let n0 = snaps(&bk);
    let (rc, out) = cli(&pkg, &[], &["upgrade", "--allow-weak"]);
    assert_eq!(rc, 0, "{out}");
    assert_eq!(disk(&pkg).0, 5);
    let (rc, out) = cli(&pkg, &[], &["list"]);
    assert_eq!(rc, 0, "{out}");
    let mut bad = vec![];
    let n1 = snaps(&bk);
    eprintln!(
        "INFO h22_s08: snapshots before upgrade {}, after upgrade+list {}",
        n0.len(),
        n1.len()
    );
    if n0.is_empty() {
        bad.push("no snapshot after the first CLI unlock and save at 4".into());
    }
    // a v4 snapshot restores into the v5 file
    let mut s = sv(&pkg);
    let v4snap = n1
        .iter()
        .map(|n| bk.join(n))
        .find(|p| version_of(&std::fs::read(p).unwrap()) == 4);
    match v4snap {
        None => bad.push("no v4 snapshot left after the upgrade".into()),
        Some(p) => match s.restore_from(&p, &pw(P)) {
            Ok(vault_sync::RestoreOutcome::Restamped { other_key, .. }) => {
                if other_key {
                    bad.push(
                        "a v4 snapshot of the same key reads as OtherKey after the upgrade".into(),
                    );
                }
                if disk(&pkg).0 != 5 {
                    bad.push("file left 5 after restoring a v4 snapshot".into());
                }
            }
            other => bad.push(format!("restore of the v4 snapshot: {other:?}")),
        },
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// h22_k*: the CLI at version 5 (decoded with the independent reader)
// ---------------------------------------------------------------------------------------------

/// 01 §1 "new vaults are written as 5 since 2026-12-19"; design §3 "A `rev` is never printed,
/// logged, exported or shown". Every read-only output of a version 5 vault with history,
/// including `get --ids` and the error paths, is scanned for every id in the file.
#[test]
fn h22_k01_cli_at_5_prints_no_value_id() {
    ensure_cli();
    let d = tempdir();
    let pkg = d.path().join("k.vault");
    let (rc, out) = cli(&pkg, &[], &["init"]);
    assert_eq!(rc, 0, "init: {out}");
    assert_eq!(disk(&pkg).0, 5, "01 §1: init writes 5");
    let (rc, out) = cli(
        &pkg,
        &[("VAULT_ITEM_PASSWORD", "k-pass-1")],
        &[
            "add",
            "--title",
            "Site",
            "--username",
            "me",
            "--password-field",
        ],
    );
    assert_eq!(rc, 0, "add: {out}");
    for k in 2..5 {
        let var = format!("k-pass-{k}");
        let (rc, out) = cli(
            &pkg,
            &[("NEWPW", &var)],
            &["edit", "Site", "--set-env", "password=NEWPW"],
        );
        assert_eq!(rc, 0, "edit: {out}");
    }
    let bytes = std::fs::read(pkg.join("vault.bin")).unwrap();
    let ids = revs_in(&bytes);
    let o = indep::open_file(&bytes, P);
    let hist_len: usize = o
        .items
        .iter()
        .map(|(_, _, p)| arr(p, "history").len())
        .sum();
    let mut bad = vec![];
    if hist_len != 3 {
        bad.push(format!("history entries after three changes: {hist_len}"));
    }
    if ids.len() < 4 {
        bad.push(format!("ids in the file: {}", ids.len()));
    }
    let outp = d.path().join("e.csv");
    let runs: Vec<Vec<&str>> = vec![
        vec!["list"],
        vec!["get", "Site"],
        vec!["get", "Site", "--reveal"],
        vec!["get", "Site", "--ids"],
        vec!["get", "Site", "--ids", "--reveal"],
        vec!["get", "nonexistent"],
        vec!["export", "--out", outp.to_str().unwrap(), "--yes"],
        vec![
            "edit",
            "Site",
            "--rm-field",
            "00000000-0000-4000-8000-000000000000",
        ],
        vec!["sync"],
        vec!["upgrade", "--allow-weak"],
    ];
    for r in &runs {
        let (_rc, out) = cli(&pkg, &[], r);
        if shows(&out, &ids) {
            bad.push(format!("`vault {}` prints a value id", r.join(" ")));
        }
    }
    if let Ok(csv) = std::fs::read_to_string(&outp) {
        if shows(&csv, &ids) {
            bad.push("the CSV export holds a value id".into());
        }
    } else {
        bad.push("export wrote no file".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §9 "a command on an older file leaves its version alone and prints "upgrade available (to
/// N): run `vault upgrade`""; the target is the current version (5). Every older fixture gets the
/// hint with 5, keeps its version through `list`, `add` and `edit`, and `vault upgrade` moves it to
/// 5 with the items kept; after it no hint shows.
#[test]
fn h22_k02_cli_hint_and_upgrade_from_every_older_version() {
    ensure_cli();
    let mut bad = vec![];
    for (fx, v0) in [
        ("v1-basic.vault", 1u16),
        ("v2-basic.vault", 2),
        ("v3-basic.vault", 3),
        ("v4-basic.vault", 4),
    ] {
        let d = tempdir();
        let pkg = pkg_with(d.path(), "h.vault", &fixture(fx));
        let (rc, out) = cli(&pkg, &[], &["list"]);
        let n_items = out.lines().count();
        if rc != 0 || !out.contains("upgrade available (to 5): run `vault upgrade`") {
            bad.push(format!(
                "{fx}: list rc={rc}, hint missing or wrong: {}",
                out.lines().last().unwrap_or("")
            ));
        }
        let (rc, _) = cli(
            &pkg,
            &[],
            &[
                "add",
                "--title",
                "added-before-upgrade",
                "--template",
                "note",
            ],
        );
        if rc != 0 || disk(&pkg).0 != v0 {
            bad.push(format!("{fx}: add rc={rc}, version now {}", disk(&pkg).0));
        }
        let (rc, out) = cli(&pkg, &[], &["upgrade", "--allow-weak"]);
        if rc != 0 || disk(&pkg).0 != 5 {
            bad.push(format!(
                "{fx}: upgrade rc={rc} -> v{}: {}",
                disk(&pkg).0,
                out.lines().next().unwrap_or("")
            ));
        }
        let (rc, out) = cli(&pkg, &[], &["list"]);
        if rc != 0 || out.contains("upgrade available") {
            bad.push(format!("{fx}: after the upgrade rc={rc}, hint still shown"));
        }
        if out.lines().count() + 1 < n_items + 1 || !out.contains("added-before-upgrade") {
            bad.push(format!(
                "{fx}: items after the upgrade: {} lines",
                out.lines().count()
            ));
        }
        let b = std::fs::read(pkg.join("vault.bin")).unwrap();
        let o = indep::open_file(&b, P);
        for (_, _, p) in &o.items {
            if get(p, "deleted_at").map(|x| x.is_null()).unwrap_or(true) {
                for f in arr(p, "fields") {
                    if get(&f, "rev").is_none() {
                        bad.push(format!("{fx}: a field without rev after `vault upgrade`"));
                    }
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Design §7 importers "imported fields and history get fresh ids"; at 4 the CLI import leaves
/// the version and the payload shape alone (01 §9 "a file below 5 keeps its payload shape").
#[test]
fn h22_k03_cli_import_by_version() {
    ensure_cli();
    let mut bad = vec![];
    for fx in ["v4-empty.vault", "v5-basic.vault"] {
        let d = tempdir();
        let pkg = pkg_with(d.path(), "i.vault", &fixture(fx));
        let v0 = disk(&pkg).0;
        let csv = d.path().join("in.csv");
        std::fs::write(
            &csv,
            "title,username,password,url,notes,totp\nImp,me,imp-pass,https://x.example,,\n",
        )
        .unwrap();
        let (rc, out) = cli(
            &pkg,
            &[],
            &["import", "--format", "csv", "--in", csv.to_str().unwrap()],
        );
        if rc != 0 {
            bad.push(format!(
                "{fx}: csv import rc={rc}: {}",
                out.lines().next().unwrap_or("")
            ));
        }
        let pux = d.path().join("in.1pux");
        std::fs::write(&pux, pux_with(PUX_LOGIN, "[]")).unwrap();
        let (rc, out) = cli(
            &pkg,
            &[],
            &["import", "--format", "1pux", "--in", pux.to_str().unwrap()],
        );
        // 00 Phase 1 names `import --format csv` only: a 1PUX import through the CLI is
        // informational (the app imports 1PUX).
        if rc != 0 {
            eprintln!(
                "INFO h22_k03 {fx}: CLI 1pux import rc={rc}: {}",
                out.lines().last().unwrap_or("")
            );
        }
        let b = std::fs::read(pkg.join("vault.bin")).unwrap();
        if version_of(&b) != v0 {
            bad.push(format!(
                "{fx}: import moved the version {v0} -> {}",
                version_of(&b)
            ));
        }
        let o = indep::open_file(&b, P);
        for (_, _, p) in &o.items {
            let title = get(p, "title").unwrap().as_text().unwrap_or("").to_string();
            if title != "Imp" && title != "pux" {
                continue;
            }
            for f in arr(p, "fields") {
                let has = get(&f, "rev").is_some();
                if has != (v0 == 5) {
                    bad.push(format!("{fx}: imported field rev present={has}"));
                }
            }
            for h in arr(p, "history") {
                let has = get(&h, "rev").is_some();
                if has != (v0 == 5) {
                    bad.push(format!("{fx}: imported entry rev present={has}"));
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 00 Phase 1 "concurrent CLI edits of one item from several processes are last-writer-wins per
/// attribute and callers serialise them"; 03 §2 the save lock "so two processes ... cannot
/// interleave a read-modify-write and lose items". At 5: twelve processes each change the
/// password of their own item; every change and every history entry survives, each entry with
/// its own id, and the file stays at 5.
#[test]
fn h22_k04_cli_concurrent_writers_at_5() {
    ensure_cli();
    let d = tempdir();
    let pkg = d.path().join("cc.vault");
    let (rc, out) = cli(&pkg, &[], &["init"]);
    assert_eq!(rc, 0, "{out}");
    let n = 12;
    for k in 0..n {
        let (rc, out) = cli(
            &pkg,
            &[("VAULT_ITEM_PASSWORD", "c-0")],
            &["add", "--title", &format!("item{k:02}"), "--password-field"],
        );
        assert_eq!(rc, 0, "{out}");
    }
    let mut kids = vec![];
    for k in 0..n {
        let mut c = std::process::Command::new(cli_exe());
        c.arg("--vault")
            .arg(&pkg)
            .args([
                "--password-env",
                "QA_MPW",
                "edit",
                &format!("item{k:02}"),
                "--set-env",
                "password=NEWPW",
            ])
            .env("QA_MPW", P)
            .env("NEWPW", format!("c-new-{k}"))
            .env("VAULT_BACKUPS_DIR", dev::backups_root(&pkg))
            .env("VAULT_CLI_SKIP_QUARANTINE_MARK", "1")
            .env(
                "VAULT_DEVICE_ID",
                format!("11111111-2222-4333-8444-{:012}", k),
            )
            .env_remove("VAULT_FILE")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        kids.push(c.spawn().unwrap());
    }
    let mut bad = vec![];
    for (k, ch) in kids.into_iter().enumerate() {
        let o = ch.wait_with_output().unwrap();
        if !o.status.success() {
            bad.push(format!(
                "writer {k}: {}",
                String::from_utf8_lossy(&o.stderr)
                    .lines()
                    .next()
                    .unwrap_or("")
            ));
        }
    }
    let v = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    if ver(&v) != 5 {
        bad.push("file left 5".into());
    }
    for k in 0..n {
        let it = v
            .items()
            .find(|i| i.title == format!("item{k:02}"))
            .unwrap();
        let f = it
            .fields
            .iter()
            .find(|f| f.kind == FieldKind::Password)
            .unwrap();
        if *f.value.expose_secret() != format!("c-new-{k}") {
            bad.push(format!("item{k:02}: the change was lost"));
        }
        if !it
            .history
            .iter()
            .any(|h| h.value.expose_secret() == "c-0" && h.rev.is_some())
        {
            bad.push(format!(
                "item{k:02}: the old value is not in history with an id"
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The library path of h22_s05: 03 §6 step 2 "At a password unlock ... the copies absorbed by
/// that unlock (at most one poll's worth) that our key does not open are opened with the password
/// just entered"; 03 §2 "an unlock processes at most 8 pending copies". A handle that watches
/// while locked sees the copy as pending and its password unlock absorbs it; the rotated key must
/// stand (the copy's header is at 5 with the lower epoch).
#[test]
fn h22_s09_password_unlock_absorbs_a_stale_upgrade_copy_seen_while_locked() {
    let d = tempdir();
    let pkg = pkg_with(d.path(), "w.vault", &fixture("v4-empty.vault"));
    let mut a = sv(&pkg);
    let n = now();
    a.edit(|v| {
        v.try_insert(Item::new("before", Uuid::nil(), n), n)
            .unwrap()
    })
    .unwrap();
    a.save().unwrap();
    let pre = std::fs::read(pkg.join("vault.bin")).unwrap();
    a.rotate_key(&pw(P), None, None, now(), &mut |_| {
        vault_sync::ResealControl::Continue
    })
    .unwrap();
    let rotated_tag = a.vault().unwrap().local_state_tag();
    let _ = a.lock();
    a.start_watching().unwrap();
    let mut stale = open_b(&pre).unwrap();
    stale.set_device_id(Uuid::new_v4());
    stale.upgrade_format(&pw(P), now()).unwrap();
    let n2 = now();
    stale
        .try_insert(Item::new("stale-item", Uuid::nil(), n2), n2)
        .unwrap();
    let copy = pkg.join("vault (other's conflicted copy 2026-12-22).bin");
    std::fs::write(&copy, stale.serialize()).unwrap();
    a.simulate_signal_overflow_for_tests();
    while a.poll() > 0 {}
    let r = a.unlock(&pw(P));
    for _ in 0..20 {
        while a.poll() > 0 {}
        if !copy.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let _ = a.save();
    let mut bad = vec![];
    if let Err(e) = r {
        bad.push(format!("unlock: {e:?}"));
    }
    let v = a.vault().unwrap();
    if v.local_state_tag() != rotated_tag {
        bad.push("the pre-rotation key came back".into());
    }
    eprintln!(
        "INFO h22_s09: copy left={}, session v{} epoch {}, items {:?}",
        copy.exists(),
        ver(v),
        v.key_epoch(),
        titles(v)
    );
    if copy.exists() {
        bad.push("the copy was not absorbed at the password unlock".into());
    } else if !titles(v).contains(&"stale-item".to_string()) {
        bad.push("the copy was deleted without its item".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// Second batch: events across an upgrade, the L-59 / L-60 fixes, legacy markers at 5, stamps
// ---------------------------------------------------------------------------------------------

fn events(rx: &crossbeam_channel::Receiver<vault_sync::SyncEvent>) -> Vec<String> {
    let mut out = vec![];
    while let Ok(e) = rx.try_recv() {
        out.push(format!("{e:?}"));
    }
    out
}

/// 03 §5 "Password changed on another device": "nonce and wrapped-key bytes are not compared, so
/// a format upgrade elsewhere, a Touch ID slot change or a re-stamp does not fire it"; 03 §8
/// `KeyRotatedOnDisk` "vault_key rotated elsewhere". Device B (session at 4, watching) sees device
/// A's upgrade of the shared file: B merges, ends at 5, and neither event fires.
#[test]
fn h22_s10_an_upgrade_elsewhere_is_not_a_password_change() {
    let d = tempdir();
    let pkg = pkg_with(d.path(), "e.vault", &fixture("v4-empty.vault"));
    let mut a = sv(&pkg);
    let n = now();
    a.edit(|v| v.try_insert(Item::new("one", Uuid::nil(), n), n).unwrap())
        .unwrap();
    a.save().unwrap();
    let mut b = sv(&pkg);
    let rx = b.subscribe();
    b.start_watching().unwrap();
    a.edit(|v| v.upgrade_format(&pw(P), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let mut seen = vec![];
    for _ in 0..40 {
        b.simulate_signal_overflow_for_tests();
        while b.poll() > 0 {}
        seen.extend(events(&rx));
        if ver(b.vault().unwrap()) == 5 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let mut bad = vec![];
    if ver(b.vault().unwrap()) != 5 {
        bad.push("B did not take the upgrade".into());
    }
    for ev in [
        "PasswordChangedElsewhere",
        "KeyRotatedOnDisk",
        "KeyMismatch",
        "CorruptOnDisk",
    ] {
        if seen.iter().any(|e| e.starts_with(ev)) {
            bad.push(format!("{ev} fired for a plain upgrade elsewhere"));
        }
    }
    // B keeps working and saving at 5
    let n2 = now();
    b.edit(|v| v.try_insert(Item::new("two", Uuid::nil(), n2), n2).unwrap())
        .unwrap();
    if let Err(e) = b.save() {
        bad.push(format!("B save after the upgrade: {e:?}"));
    }
    if disk(&pkg).0 != 5 {
        bad.push("file left 5".into());
    }
    eprintln!("INFO h22_s10 events on B: {seen:?}");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §6 step 4 (security review 2026-12-11 L-59, commit c4cee1f): "Something that is not a
/// regular file at our blob's path is never opened or followed ...: a symlink, pipe or socket is
/// moved aside into `attachments/orphaned/` as it is and the package's authenticated copy is
/// published ...; a DIRECTORY is left alone and the package is kept, waiting (`WaitingForBlobs`),
/// until the directory is gone".
#[test]
fn h22_s11_special_entries_at_our_blob_path() {
    let mut bad = vec![];
    for kind in ["symlink", "directory"] {
        let d = tempdir();
        let pkg = pkg_with(d.path(), "s.vault", &fixture("v5-basic.vault"));
        let mut a = sv(&pkg);
        let refs: Vec<(Uuid, Uuid)> = a
            .vault()
            .unwrap()
            .attachment_refs()
            .map(|(i, r)| (i, r.id))
            .collect();
        for (i, x) in refs {
            a.remove_attachment(i, x, now()).unwrap();
        }
        a.save().unwrap();
        let _ = a.lock();
        let other = d.path().join("s 2.vault");
        dev::copy_dir(&pkg, &other);
        let (id, aid) = {
            let mut o = sv(&other);
            add_item_with_attachment(&mut o, "pk", b"package-blob")
        };
        let name = attachment::blob_file_name(aid);
        let ours = pkg.join("attachments").join(&name);
        let target = d.path().join("elsewhere.txt");
        std::fs::write(&target, b"do not touch").unwrap();
        match kind {
            "symlink" => std::os::unix::fs::symlink(&target, &ours).unwrap(),
            _ => std::fs::create_dir(&ours).unwrap(),
        }
        a.unlock(&pw(P)).unwrap();
        a.start_watching().unwrap();
        for _ in 0..30 {
            a.simulate_signal_overflow_for_tests();
            while a.poll() > 0 {}
            if !other.exists() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        if std::fs::read(&target).ok().as_deref() != Some(&b"do not touch"[..]) {
            bad.push(format!("{kind}: the symlink's target was changed"));
        }
        match kind {
            "symlink" => {
                if other.exists() {
                    bad.push("symlink: package not absorbed".into());
                }
                if read_att(&a, id, aid).as_deref() != Some(&b"package-blob"[..]) {
                    bad.push("symlink: the package's copy was not published".into());
                }
                let q = dev::ls(&pkg.join("attachments/orphaned"));
                if !q.iter().any(|n| n.starts_with(&name)) {
                    bad.push(format!("symlink: not moved aside into orphaned/: {q:?}"));
                }
            }
            _ => {
                if !other.exists() {
                    bad.push(
                        "directory: the package was discarded while our path is a directory".into(),
                    );
                }
                if !ours.is_dir() {
                    bad.push("directory: our directory was moved or removed".into());
                }
                std::fs::remove_dir(&ours).ok();
                for _ in 0..30 {
                    a.simulate_signal_overflow_for_tests();
                    while a.poll() > 0 {}
                    if !other.exists() {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                if other.exists() {
                    bad.push("directory: package still waiting after the directory went".into());
                }
                if read_att(&a, id, aid).as_deref() != Some(&b"package-blob"[..]) {
                    bad.push("directory: blob not published after the directory went".into());
                }
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §4 (security review 2026-12-11 L-60, commit c4cee1f): "from just before the restore's merge
/// read until its save ends, every read of `vault.bin` whose bytes differ from the last
/// pre-restore copy is first written as one more automatic snapshot, from the very bytes that are
/// then merged, when it opens with our key". A peer's file lands inside the restore's save (from
/// the before-write hook, which runs after the pre-write merge): the save's rename check fails,
/// the save re-reads and merges; that file must be kept as a snapshot and its item merged.
#[test]
fn h22_s12_a_file_landing_during_a_restore_is_kept() {
    let d = tempdir();
    let pkg = pkg_with(d.path(), "late.vault", &fixture("v5-basic.vault"));
    let mut a = sv(&pkg);
    let n = now();
    a.edit(|v| {
        v.try_insert(Item::new("in-backup", Uuid::nil(), n), n)
            .unwrap()
    })
    .unwrap();
    a.save().unwrap();
    let snap = a.backup_now().unwrap();
    let n2 = now();
    a.edit(|v| {
        v.try_insert(Item::new("after-backup", Uuid::nil(), n2), n2)
            .unwrap()
    })
    .unwrap();
    a.save().unwrap();
    // the peer's file: current state plus one item
    let mut peer = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    peer.set_device_id(Uuid::new_v4());
    let n3 = now();
    peer.try_insert(Item::new("late-peer", Uuid::nil(), n3), n3)
        .unwrap();
    let late = peer.serialize();
    let late2 = late.clone();
    let pkg2 = pkg.clone();
    let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let f2 = fired.clone();
    a.set_before_write(Some(Box::new(move |_v: &mut UnlockedVault| {
        if !f2.swap(true, std::sync::atomic::Ordering::SeqCst) {
            let tmp = pkg2.join(".late.tmp");
            std::fs::write(&tmp, &late2).unwrap();
            std::fs::rename(&tmp, pkg2.join("vault.bin")).unwrap();
        }
        false
    })));
    let bk = dev::bk(&pkg);
    let r = a.restore_from(&snap, &pw(P));
    a.set_before_write(None);
    let mut bad = vec![];
    if !fired.load(std::sync::atomic::Ordering::SeqCst) {
        bad.push("the hook never ran inside the restore".into());
    }
    match &r {
        Ok(vault_sync::RestoreOutcome::Restamped { saved, .. }) => {
            if !saved {
                eprintln!("INFO h22_s12: restore saved=false");
            }
        }
        other => bad.push(format!("restore: {other:?}")),
    }
    let kept = dev::ls(&bk)
        .into_iter()
        .any(|n| std::fs::read(bk.join(&n)).ok().as_deref() == Some(&late[..]));
    if !kept {
        bad.push("the file that landed during the restore was not kept as a snapshot".into());
    }
    let v = a.vault().unwrap();
    let all: Vec<String> = v
        .items_including_deleted()
        .map(|i| i.title.clone())
        .collect();
    if !all.contains(&"late-peer".to_string()) {
        bad.push("the late file's item is not in the vault".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §4 `removed_history` "version 5: kept and read as a legacy list (it removes only an entry
/// whose derived `rev` it names, design §3)"; design §3 "a legacy stamp `s` removes an entry only
/// if the entry's `rev` equals the history-form id derived from (namespace, `s`, value)";
/// 01 §9 read normal form "a derived entry whose value's field-form id is marked" is dropped.
#[test]
fn h22_c16_legacy_stamps_and_field_form_markers_at_5() {
    let (item, fa, fb) = (uid(), uid(), uid());
    let s = M - 100;
    let fields = vec![f5(fa, "cur-a", M, Some(by(&uid())), None), {
        let mut f = field_v(Some(fb), "pin", "pin", "cur-b", M);
        set(&mut f, "rev", by(&uid()));
        f
    }];
    let history = vec![
        hentry(
            "legacy-derived",
            s,
            Some(fa),
            Some(by(&dh(&fa, s, "legacy-derived"))),
        ),
        hentry("legacy-random", s, Some(fa), Some(by(&uid()))),
        hentry(
            "marked-val",
            s - 10,
            Some(fa),
            Some(by(&dh(&fa, s - 10, "marked-val"))),
        ),
        hentry(
            "marked-val",
            s - 11,
            Some(fb),
            Some(by(&dh(&fb, s - 11, "marked-val"))),
        ),
        hentry("marked-val", s - 12, Some(fa), Some(by(&uid()))),
    ];
    let markers = vec![marker(&dv(&fa, "marked-val"), M - 1)];
    let mut plain = item5(fields, history, markers);
    set(&mut plain, "removed_history", Value::Array(vec![i(s)]));
    let b = file(5, &[(item, M, plain)]);
    let v = open_b(&b).expect("opens");
    let it = v.get(Uuid::from_bytes(item)).unwrap();
    let has = |val: &str, f: [u8; 16], at: u64| {
        it.history.iter().any(|h| {
            h.value.expose_secret() == val
                && h.field_id == Some(Uuid::from_bytes(f))
                && h.replaced_at == at
        })
    };
    let mut bad: Vec<String> = vec![];
    if has("legacy-derived", fa, s) {
        bad.push("a derived entry named by a legacy stamp survived".into());
    }
    if !has("legacy-random", fa, s) {
        bad.push("a random-id entry at a legacy stamp was removed (legacy stamps apply only to derived ids)".into());
    }
    if has("marked-val", fa, s - 10) {
        bad.push("a derived entry of a field-form-marked value in that field survived".into());
    }
    if !has("marked-val", fb, s - 11) {
        bad.push("a derived entry of the same value under ANOTHER field was removed".into());
    }
    if !has("marked-val", fa, s - 12) {
        bad.push("a random-id entry of a field-form-marked value was removed".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 `upgrade_format`: "stamps the header at its own `slots_modified_at` + 1"; 01 §2 every stamp
/// is a u64. A version 4 header at the greatest stamp (only a key holder can bind one, through the
/// manifest) must not panic or wrap to a small stamp that loses every header merge.
#[test]
fn h22_c17_upgrade_of_a_header_at_the_greatest_stamp() {
    let b = fixture("v4-basic.vault");
    let edited = w1129::reseal(&b, P, |h| set(h, "slots_modified_at", i(u64::MAX)));
    let v = open_b(&edited).expect("a header at u64::MAX opens");
    let r = std::panic::catch_unwind(move || {
        let mut v = v;
        let r = v.upgrade_format(&pw(P), M);
        (r, v.header().slots_modified_at, ver(&v))
    });
    match r {
        Err(_) => panic!("upgrade_format panicked on a header stamped u64::MAX"),
        Ok((r, stamp, version)) => {
            eprintln!("INFO h22_c17: upgrade -> {r:?}, stamp {stamp:?}, version {version}");
            if r.is_ok() {
                assert!(
                    stamp.unwrap_or(0) >= u64::MAX - 1,
                    "the upgraded header's stamp wrapped to {stamp:?}"
                );
            }
        }
    }
}

/// Design Revision 4 "Restore at 5": "a second restore of one backup moves stamps only
/// (`restore5_tests`)"; 02 `restore_content_from` at 5 "the replaced password or PIN is recorded
/// at the restore stamp `t`" (once).
#[test]
fn h22_c18_a_second_restore_of_one_backup_records_nothing_new() {
    let mut v = V::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4());
    let d = v.device_id();
    let mut it = Item::new("r", d, M);
    it.fields
        .push(Field::new("pw", FieldKind::Password, pw("r-1"), M));
    let id = v.try_insert(it, M).unwrap();
    let fid = v.get(id).unwrap().fields[0].id;
    let backup = v.serialize();
    v.set_field(id, fid, pw("r-2"), M + 10).unwrap();
    let bk = || open_b(&backup).unwrap();
    v.restore_content_from(&bk(), RestoreSource::SameKey, M + 20)
        .unwrap();
    let h1: Vec<String> = v
        .get(id)
        .unwrap()
        .history
        .iter()
        .map(|h| h.value.expose_secret().to_string())
        .collect();
    let cur1 = v.get(id).unwrap().fields[0]
        .value
        .expose_secret()
        .to_string();
    v.restore_content_from(&bk(), RestoreSource::SameKey, M + 30)
        .unwrap();
    let h2: Vec<String> = v
        .get(id)
        .unwrap()
        .history
        .iter()
        .map(|h| h.value.expose_secret().to_string())
        .collect();
    let cur2 = v.get(id).unwrap().fields[0]
        .value
        .expose_secret()
        .to_string();
    let mut bad = vec![];
    if cur1 != "r-1" || cur2 != "r-1" {
        bad.push("the backup's value is not current after the restores".into());
    }
    if !h1.contains(&"r-2".to_string()) {
        bad.push("the first restore did not record the replaced value".into());
    }
    if h2.len() != h1.len() {
        bad.push(format!(
            "the second restore changed the history: {} -> {} entries",
            h1.len(),
            h2.len()
        ));
    }
    // Design §9 (2): an entry is hidden only when BOTH its rev and its value are the field's
    // current ones; the restore gives the restored value a fresh rev, so the earlier record of
    // "r-1" stays listed (see h22_c20 and the report's Notes).
    if h2.iter().any(|x| x == "r-1") {
        eprintln!(
            "INFO h22_c18: after the restore the history still lists the current value under its old id"
        );
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 `set_field` "format 5: ... the value already there restamps the field and records nothing";
/// through the CLI's `edit --set-env` too.
#[test]
fn h22_c19_setting_the_same_value_records_nothing_at_5() {
    ensure_cli();
    let d = tempdir();
    let pkg = d.path().join("same.vault");
    let (rc, out) = cli(&pkg, &[], &["init"]);
    assert_eq!(rc, 0, "{out}");
    let (rc, out) = cli(
        &pkg,
        &[("VAULT_ITEM_PASSWORD", "same-1")],
        &["add", "--title", "S", "--password-field"],
    );
    assert_eq!(rc, 0, "{out}");
    for _ in 0..3 {
        let (rc, out) = cli(
            &pkg,
            &[("NEWPW", "same-1")],
            &["edit", "S", "--set-env", "password=NEWPW"],
        );
        assert_eq!(rc, 0, "{out}");
    }
    let v = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    let it = v.items().find(|i| i.title == "S").unwrap();
    assert!(
        it.history.is_empty(),
        "{} history entries after setting the same value three times",
        it.history.len()
    );
}

/// Release notes (design, end): "Password and PIN history no longer lists the value a field holds
/// now." Design §9 (2), as decided: "hide and protect an entry only when BOTH its `rev` and its
/// value equal the field's current ones". 02 `is_current_value` "(the entry names the field and
/// carries both the field's value id and its value)". A value set back by the user (A -> B -> A)
/// gets a fresh id (design §4 "A write that changes a field's VALUE gives the field a new random
/// `rev`"), so the earlier record of A is not "current" and stays listed. This check pins the
/// design rule and reports the release-note wording as INFO.
#[test]
fn h22_c20_a_value_set_back_is_listed_by_the_design_rule() {
    let mut v = V::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4());
    let d = v.device_id();
    let mut it = Item::new("b", d, M);
    it.fields
        .push(Field::new("pw", FieldKind::Password, pw("A-val"), M));
    let id = v.try_insert(it, M).unwrap();
    let fid = v.get(id).unwrap().fields[0].id;
    v.set_field(id, fid, pw("B-val"), M + 1).unwrap();
    v.set_field(id, fid, pw("A-val"), M + 2).unwrap();
    let it = v.get(id).unwrap();
    let listed: Vec<&HistoryEntry> = it
        .history
        .iter()
        .filter(|h| !it.is_current_value(h))
        .collect();
    let shows_current = listed.iter().any(|h| h.value.expose_secret() == "A-val");
    if shows_current {
        eprintln!(
            "INFO h22_c20: after A -> B -> A the listed history holds A, the current value (release note says it no longer does)"
        );
    }
    assert!(
        listed.iter().any(|h| h.value.expose_secret() == "B-val"),
        "B is not listed"
    );
}

// ---------------------------------------------------------------------------------------------
// Third batch
// ---------------------------------------------------------------------------------------------

/// 01 §9 "Every `FORMAT_VERSION` keeps its fixtures ... a test opens every fixture"; "Version 5":
/// `upgrade_format` "gives every existing value and entry a DERIVED id ... restamping nothing";
/// design §5 "adoption by merge equals `upgrade_format`". Every pre-5 fixture is upgraded: every
/// field of every item (sections and unknown kinds included) carries the field-form id of its
/// value, no record stamp moves, the result re-opens, and a v5 copy merged with the v4 original
/// changes nothing.
#[test]
fn h22_c21_every_older_fixture_upgrades_cleanly() {
    let mut bad = vec![];
    let names: Vec<String> = std::fs::read_dir(fixtures_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".vault") && !n.starts_with("v5-"))
        .collect();
    for fx in names {
        let b = fixture(&fx);
        let Ok(mut v) = open_b(&b) else {
            bad.push(format!("{fx}: does not open"));
            continue;
        };
        let before: std::collections::BTreeMap<Uuid, u64> = v
            .items_including_deleted()
            .map(|i| (i.id, i.modified_at))
            .collect();
        if let Err(e) = v.upgrade_format(&pw(P), M) {
            bad.push(format!("{fx}: upgrade {e:?}"));
            continue;
        }
        let out = v.serialize();
        let re = match open_b(&out) {
            Ok(r) => r,
            Err(e) => {
                bad.push(format!("{fx}: upgraded file does not re-open: {e:?}"));
                continue;
            }
        };
        for it in re.items_including_deleted() {
            if before.get(&it.id) != Some(&it.modified_at) {
                bad.push(format!("{fx}: item stamp moved"));
            }
            for f in &it.fields {
                let want = Rev::from_bytes(
                    dv(f.id.as_bytes(), f.value.expose_secret())
                        .try_into()
                        .unwrap(),
                );
                if f.rev.as_ref() != Some(&want) {
                    bad.push(format!("{fx}: a {:?} field without its derived id", f.kind));
                }
            }
            for h in &it.history {
                if h.rev.is_none() {
                    bad.push(format!("{fx}: a history entry without an id"));
                }
            }
        }
        // adoption by merge: a v5 copy merged with the v4 original changes nothing
        let mut up = open_b(&out).unwrap();
        match up.merge_from(&open_b(&b).unwrap()) {
            Ok(r) if r.changed() => bad.push(format!(
                "{fx}: merging the v4 original into its upgrade changed {r:?}"
            )),
            Ok(_) => {}
            Err(e) => bad.push(format!("{fx}: merge refused {e:?}")),
        }
        let mut four = open_b(&b).unwrap();
        match four.merge_from(&open_b(&out).unwrap()) {
            Ok(_) => {
                if snap_vault(&four) != snap_vault(&re) {
                    bad.push(format!(
                        "{fx}: adoption by merge differs from upgrade_format"
                    ));
                }
            }
            Err(e) => bad.push(format!("{fx}: adoption merge refused {e:?}")),
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §3 "Before every `save`, re-read the primary and merge it in (pre-write merge)"; the
/// NewerVersion refusal is for a version "strictly above ours"; 01 §9 a merge with a copy at 5
/// gives 5. A session at 4 that is not watching saves after another handle upgraded the file:
/// the save merges, writes 5, and is not refused.
#[test]
fn h22_s13_a_v4_session_saves_over_an_upgraded_file() {
    let d = tempdir();
    let pkg = pkg_with(d.path(), "pw.vault", &fixture("v4-empty.vault"));
    let mut a = sv(&pkg);
    let mut b = sv(&pkg);
    b.edit(|v| v.upgrade_format(&pw(P), now()))
        .unwrap()
        .unwrap();
    let n = now();
    b.edit(|v| {
        v.try_insert(Item::new("from-b", Uuid::nil(), n), n)
            .unwrap()
    })
    .unwrap();
    b.save().unwrap();
    assert_eq!(disk(&pkg).0, 5);
    let n2 = now();
    a.edit(|v| {
        v.try_insert(Item::new("from-a", Uuid::nil(), n2), n2)
            .unwrap()
    })
    .unwrap();
    let r = a.save();
    let mut bad = vec![];
    if let Err(e) = &r {
        bad.push(format!("save of a v4 session over a v5 file: {e:?}"));
    }
    if disk(&pkg).0 != 5 {
        bad.push(format!("file now at {}", disk(&pkg).0));
    }
    let v = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    let tl = titles(&v);
    if !tl.contains(&"from-a".to_string()) || !tl.contains(&"from-b".to_string()) {
        bad.push(format!("items on disk: {tl:?}"));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §3 step 6f: "if b or e fails (a merge refused, e.g. across format versions, §5 "Key
/// epoch"...) → SyncEvent::Error and the session stands in a key mismatch: the file is already
/// recorded as seen, so without that the next save would write over it unmerged; the password
/// unlock merges it with the password". A file under OUR key that the merge refuses (a key
/// holder's v4 file claiming a higher epoch than our v5 session) reaches the watcher.
#[test]
fn h22_s14_a_refused_watcher_merge_never_overwrites_the_file() {
    let d = tempdir();
    let pkg = pkg_with(d.path(), "w6.vault", &fixture("v4-empty.vault"));
    let mut a = sv(&pkg);
    a.edit(|v| v.upgrade_format(&pw(P), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let rx = a.subscribe();
    a.start_watching().unwrap();
    // a v4 file, same key, claiming epoch 3, with one more item
    let mut four = v4_vault(Uuid::new_v4());
    let n = now();
    four.try_insert(Item::new("in-v4-file", Uuid::nil(), n), n)
        .unwrap();
    let base = four.serialize();
    let edited = w1129::reseal(&base, P, |h| set(h, "key_epoch", i(3)));
    open_b(&edited).expect("the crafted v4 file opens");
    std::fs::write(pkg.join(".t"), &edited).unwrap();
    std::fs::rename(pkg.join(".t"), pkg.join("vault.bin")).unwrap();
    let mut seen = vec![];
    for _ in 0..20 {
        a.simulate_signal_overflow_for_tests();
        while a.poll() > 0 {}
        seen.extend(events(&rx));
        if seen
            .iter()
            .any(|e| e.starts_with("KeyMismatch") || e.starts_with("Merged"))
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let n2 = now();
    a.edit(|v| {
        v.try_insert(Item::new("local", Uuid::nil(), n2), n2)
            .unwrap()
    })
    .unwrap();
    let r = a.save();
    let on_disk = std::fs::read(pkg.join("vault.bin")).unwrap();
    let mut bad: Vec<String> = vec![];
    eprintln!("INFO h22_s14: events {seen:?}; save {r:?}");
    let merged = open_b(&on_disk)
        .ok()
        .map(|v| titles(&v))
        .unwrap_or_default();
    if on_disk != edited && !merged.contains(&"in-v4-file".to_string()) {
        bad.push("the refused file was overwritten without its content".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 00 Phase 1 and 03 §2 (save lock): concurrent CLI processes never lose an item. A `vault
/// upgrade` runs while eight `add` processes write the same v4 vault: every item survives and
/// the file ends at 5.
#[test]
fn h22_k05_cli_upgrade_racing_adds() {
    ensure_cli();
    let d = tempdir();
    let pkg = pkg_with(d.path(), "race.vault", &fixture("v4-empty.vault"));
    let spawn = |args: Vec<String>, k: usize| {
        let mut c = std::process::Command::new(cli_exe());
        c.arg("--vault")
            .arg(&pkg)
            .args(["--password-env", "QA_MPW"])
            .args(&args)
            .env("QA_MPW", P)
            .env("VAULT_BACKUPS_DIR", dev::backups_root(&pkg))
            .env("VAULT_CLI_SKIP_QUARANTINE_MARK", "1")
            .env(
                "VAULT_DEVICE_ID",
                format!("11111111-2222-4333-8444-{:012}", k),
            )
            .env_remove("VAULT_FILE")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped());
        c.spawn().unwrap()
    };
    let mut kids = vec![];
    for k in 0..8 {
        kids.push(spawn(
            vec![
                "add".into(),
                "--title".into(),
                format!("race{k}"),
                "--template".into(),
                "note".into(),
            ],
            k,
        ));
        if k == 3 {
            kids.push(spawn(vec!["upgrade".into(), "--allow-weak".into()], 99));
        }
    }
    let mut bad = vec![];
    for ch in kids {
        let o = ch.wait_with_output().unwrap();
        if !o.status.success() {
            bad.push(
                String::from_utf8_lossy(&o.stderr)
                    .lines()
                    .last()
                    .unwrap_or("")
                    .to_string(),
            );
        }
    }
    let v = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    if ver(&v) != 5 {
        bad.push(format!("file at {}", ver(&v)));
    }
    let tl = titles(&v);
    for k in 0..8 {
        if !tl.contains(&format!("race{k}")) {
            bad.push(format!("race{k} lost"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// h22_s05 with the legitimate direction: another Mac replaced the key (5, epoch 1) and its file
/// arrives as a provider's conflicted copy beside our file (5, epoch 0). Through `vault sync`.
/// Retargeted 2026-12-22 (review W-b, owner decision "ask instead"; 03 §6 step 2): a plain unlock
/// never changes the vault key because of a copy. Plain `vault sync` leaves the copy in place
/// byte for byte, keeps the file's key, names the copy and `--accept-key`, and exits "not
/// converged"; `vault sync --accept-key` (the explicit step, same password) then takes the copy's
/// key and absorbs it. Before, plain `vault sync` absorbed it and took the key.
#[test]
fn h22_s15_cli_sync_a_rotated_copy_under_the_same_password() {
    ensure_cli();
    let d = tempdir();
    let pkg = d.path().join("rc.vault");
    let (rc, out) = cli(&pkg, &[], &["init"]);
    assert_eq!(rc, 0, "{out}");
    let (rc, out) = cli(&pkg, &[], &["add", "--title", "mine", "--template", "note"]);
    assert_eq!(rc, 0, "{out}");
    let mut other = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    other.set_device_id(Uuid::new_v4());
    let n = now();
    other
        .try_insert(Item::new("theirs", Uuid::nil(), n), n)
        .unwrap();
    other.rotate_vault_key(&pw(P), now()).unwrap();
    let rotated_tag = other.local_state_tag();
    let copy = pkg.join("vault (Other Mac's conflicted copy 2026-12-22).bin");
    let copy_bytes = other.serialize();
    std::fs::write(&copy, &copy_bytes).unwrap();
    let mut bad: Vec<String> = vec![];
    // The plain run: offered, not merged.
    let (rc, out) = cli(&pkg, &[], &["sync"]);
    let plain = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    eprintln!(
        "INFO h22_s15 plain: rc={rc} copy kept={} key kept={}: {}",
        std::fs::read(&copy).ok().as_deref() == Some(&copy_bytes[..]),
        plain.local_state_tag() != rotated_tag,
        out.lines()
            .filter(|l| !l.starts_with("warning: this vault's encryption"))
            .collect::<Vec<_>>()
            .join(" | ")
    );
    if rc == 0 {
        bad.push("plain `vault sync` reported converged with a key offer pending".into());
    }
    if std::fs::read(&copy).ok().as_deref() != Some(&copy_bytes[..]) {
        bad.push("plain `vault sync` changed or removed the offered copy".into());
    }
    if plain.local_state_tag() == rotated_tag || titles(&plain).contains(&"theirs".to_string()) {
        bad.push("plain `vault sync` merged the copy or took its key".into());
    }
    // Retargeted 2026-12-22 (review of the fix set): the CLI says "another vault key".
    if !out.contains("holds another vault key") || !out.contains("--accept-key") {
        bad.push(format!("plain `vault sync` did not name the offer: {out}"));
    }
    let (rc, out) = cli(&pkg, &[], &["sync", "--accept-key"]);
    let after = open_b(&std::fs::read(pkg.join("vault.bin")).unwrap()).unwrap();
    let copy_left = dev::ls(&pkg).iter().any(|n| n.contains("conflicted copy"));
    eprintln!(
        "INFO h22_s15: rc={rc} copy left={copy_left} epoch {} rotated key adopted={} items {:?}: {}",
        after.key_epoch(),
        after.local_state_tag() == rotated_tag,
        titles(&after),
        out.lines()
            .filter(|l| !l.starts_with("warning: this vault's encryption"))
            .collect::<Vec<_>>()
            .join(" | ")
    );
    if rc != 0
        || copy_left
        || !titles(&after).contains(&"theirs".to_string())
        || after.local_state_tag() != rotated_tag
    {
        bad.push(format!(
            "03 §6 step 2: `vault sync --accept-key` did not take the key and absorb the copy (rc={rc}; {})",
            out.lines().filter(|l| l.starts_with("error")).collect::<Vec<_>>().join(" | ")
        ));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 "Two passwords": "the next `unlock` with the file's password then merges the two at one
/// version", by the epoch first ("so the epoch, then the stamp, decides as at one version and the
/// result may carry the other side's key"); 03 §3 step 6e "if ours has anything the on-disk copy
/// lacks ... → save()". Variant of the ledger's f5_42 where neither side has an item the other
/// lacks: Mac A at 4 changed the password with a key replacement (epoch 1), Mac B only upgraded
/// (epoch 0) and B's file replaces A's. After both entries A's header and key win, so the file
/// must end under A's key and password (and stay so after a lock and an unlock with A's password).
/// Staged change of 2026-12-22: `upgrade_session_for_merge` no longer marks the session dirty.
#[test]
fn h22_s16_two_passwords_with_nothing_new_on_either_side() {
    const P2: &str = "hunt 1222 second password";
    let d = tempdir();
    let pa = pkg_with(&d.path().join("a"), "t.vault", &fixture("v4-empty.vault"));
    let mut a = sv(&pa);
    let n = now();
    a.edit(|v| v.try_insert(Item::new("A1", Uuid::nil(), n), n).unwrap())
        .unwrap();
    a.save().unwrap();
    let f0 = std::fs::read(pa.join("vault.bin")).unwrap();
    // B: the same file, upgraded only
    let mut b = open_b(&f0).unwrap();
    b.set_device_id(Uuid::new_v4());
    b.upgrade_format(&pw(P), now()).unwrap();
    let fb = b.serialize();
    // A: password change with key replacement at 4
    std::thread::sleep(std::time::Duration::from_millis(5));
    a.edit(|v| v.change_password_and_rotate(&pw(P), &pw(P2), KdfParams::for_tests(), now()))
        .unwrap()
        .unwrap();
    a.save().unwrap();
    let a_tag = a.vault().unwrap().local_state_tag();
    a.start_watching().unwrap();
    std::fs::write(pa.join(".t"), &fb).unwrap();
    std::fs::rename(pa.join(".t"), pa.join("vault.bin")).unwrap();
    a.simulate_signal_overflow_for_tests();
    while a.poll() > 0 {}
    let mut bad = vec![];
    let e1 = a.unlock(&pw(P2));
    if !matches!(e1, Err(vault_sync::SyncError::SessionUpgraded)) {
        bad.push(format!("first entry (A's password): {e1:?}"));
    }
    let e2 = a.unlock(&pw(P));
    if let Err(e) = &e2 {
        bad.push(format!("second entry (the file's password): {e:?}"));
    }
    let _ = a.save();
    while a.poll() > 0 {}
    if a.vault().map(|v| v.local_state_tag()) != Some(a_tag) {
        bad.push("the session does not hold A's key after both entries".into());
    }
    let file = std::fs::read(pa.join("vault.bin")).unwrap();
    let opens_p2 = LockedVault::parse(&file).unwrap().unlock(&pw(P2)).is_ok();
    let opens_p = LockedVault::parse(&file).unwrap().unlock(&pw(P)).is_ok();
    eprintln!(
        "INFO h22_s16: after both entries: dirty={} file v{} epoch {}, opens with A's password {opens_p2}, with B's {opens_p}",
        a.is_dirty(),
        disk(&pa).0,
        disk(&pa).1
    );
    if !opens_p2 || opens_p {
        bad.push(format!(
            "the file on disk is not under A's later change (opens with A's password: {opens_p2}, with the older one: {opens_p})"
        ));
    }
    // a lock and a fresh unlock with A's password
    let lo = a.lock();
    let r = a.unlock(&pw(P2));
    eprintln!("INFO h22_s16: lock {lo:?}; unlock with A's password {r:?}");
    if r.is_err() {
        bad.push(format!("after a lock, A's password does not unlock: {r:?}"));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 "Two passwords": "If the session locks between the two entries, `lock` keeps the (now
/// upgraded) session as an Unsaved copy, as it kept the un-upgraded one before"; 03 §4 an Unsaved
/// copy is written "when it is dirty or its saved state is no longer on disk (key mismatch, ...)";
/// 05 "This Mac holds the later key: ... If it is refused, choose Restore from a backup… and the
/// Unsaved edits copy". Same pair as h22_s16 with no unsaved edit on A: A locks after the first
/// (halfway) entry. A's later key and password exist only in A's session, so the lock must keep
/// it, and that copy must open with A's password.
#[test]
fn h22_s17_lock_between_the_two_entries_keeps_the_later_key() {
    const P2: &str = "hunt 1222 second password";
    let mut bad = vec![];
    for halfway in [false, true] {
        let d = tempdir();
        let pa = pkg_with(&d.path().join("a"), "t.vault", &fixture("v4-empty.vault"));
        let mut a = sv(&pa);
        let n = now();
        a.edit(|v| v.try_insert(Item::new("A1", Uuid::nil(), n), n).unwrap())
            .unwrap();
        a.save().unwrap();
        let f0 = std::fs::read(pa.join("vault.bin")).unwrap();
        let mut b = open_b(&f0).unwrap();
        b.set_device_id(Uuid::new_v4());
        b.upgrade_format(&pw(P), now()).unwrap();
        let fb = b.serialize();
        std::thread::sleep(std::time::Duration::from_millis(5));
        a.edit(|v| v.change_password_and_rotate(&pw(P), &pw(P2), KdfParams::for_tests(), now()))
            .unwrap()
            .unwrap();
        a.save().unwrap();
        a.start_watching().unwrap();
        std::fs::write(pa.join(".t"), &fb).unwrap();
        std::fs::rename(pa.join(".t"), pa.join("vault.bin")).unwrap();
        a.simulate_signal_overflow_for_tests();
        while a.poll() > 0 {}
        if halfway {
            let e1 = a.unlock(&pw(P2));
            if !matches!(e1, Err(vault_sync::SyncError::SessionUpgraded)) {
                bad.push(format!("halfway={halfway}: first entry {e1:?}"));
            }
        }
        let lo = a.lock();
        let bk = dev::bk(&pa);
        let copies: Vec<PathBuf> = dev::ls(&bk)
            .into_iter()
            .filter(|n| n.contains("unsaved"))
            .map(|n| bk.join(n))
            .collect();
        let opens_p2 = copies.iter().any(|p| {
            LockedVault::parse(&std::fs::read(p).unwrap())
                .and_then(|l| l.unlock(&pw(P2)))
                .is_ok()
        });
        let snaps_p2 = dev::ls(&bk).into_iter().any(|n| {
            LockedVault::parse(&std::fs::read(bk.join(&n)).unwrap())
                .and_then(|l| l.unlock(&pw(P2)))
                .is_ok()
        });
        eprintln!(
            "INFO h22_s17 halfway={halfway}: lock {lo:?}; unsaved copies {}; one opens with A's password {opens_p2}; any local file opens with it {snaps_p2}",
            copies.len()
        );
        if !snaps_p2 {
            bad.push(format!(
                "halfway={halfway}: after the lock no file on this Mac holds A's key and password (lock {lo:?})"
            ));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §7 "A `Malformed` text quotes at most 64 characters of a value read from the file"; 01 §7
/// format 5 refusals "never a value id or a value"; CLAUDE.md "Never log them". Decrypted maps at 5
/// with a secret-looking string in the wrong place (as a field value of the wrong type, inside
/// `prior`, as a marker id, as a history value of the wrong type): the error text must not carry
/// the secret.
#[test]
fn h22_c22_decrypted_type_errors_do_not_quote_secrets() {
    const S: &str = "hunter2-very-secret-value";
    let (item, fid) = (uid(), uid());
    let good = by(&uid());
    let mut cases: Vec<(&str, Value)> = vec![];
    let mut f = f5(fid, "x", M, Some(good.clone()), None);
    set(&mut f, "value", by(S.as_bytes()));
    cases.push(("field value as bytes", item5(vec![f], vec![], vec![])));
    let mut f = f5(fid, "x", M, Some(good.clone()), None);
    set(&mut f, "value", Value::Array(vec![t(S)]));
    cases.push(("field value as array", item5(vec![f], vec![], vec![])));
    cases.push((
        "prior element text",
        item5(
            vec![f5(
                fid,
                "x",
                M,
                Some(good.clone()),
                Some(vec![Value::Array(vec![t(S), i(1)])]),
            )],
            vec![],
            vec![],
        ),
    ));
    cases.push((
        "marker rev text",
        item5(
            vec![f5(fid, "x", M, Some(good.clone()), None)],
            vec![],
            vec![map(vec![("rev", t(S)), ("removed_at", i(1))])],
        ),
    ));
    cases.push((
        "history value bytes",
        item5(
            vec![f5(fid, "x", M, Some(good.clone()), None)],
            vec![map(vec![
                ("value", by(S.as_bytes())),
                ("replaced_at", i(1)),
                ("field_id", by(&fid)),
                ("rev", by(&uid())),
            ])],
            vec![],
        ),
    ));
    cases.push((
        "rev as a long text",
        item5(vec![f5(fid, "x", M, Some(t(S)), None)], vec![], vec![]),
    ));
    let mut bad = vec![];
    for (name, plain) in cases {
        let b = file(5, &[(item, M, plain)]);
        match open_b(&b) {
            Err(VaultError::Malformed(m)) => {
                let hexs: String = S.as_bytes().iter().map(|b| format!("{b:02x}")).collect();
                let dbg = format!("{:?}", &S.as_bytes()[..8]);
                if m.contains("hunter2")
                    || m.contains(&hexs[..16])
                    || m.contains(&dbg[..dbg.len() - 1])
                {
                    bad.push(format!("{name}: the Malformed text quotes the secret"));
                }
            }
            Err(e) => {
                let m = format!("{e:?} {e}");
                if m.contains("hunter2") {
                    bad.push(format!("{name}: the error quotes the secret"));
                }
            }
            Ok(_) => eprintln!("INFO h22_c22 {name}: accepted"),
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
