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
/// 01 §9 "What a format 5 file can still carry from an upgrade" / design §6: field form "v" || value under the field id.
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

// ---------------------------------------------------------------------------------------------
// h22_c01..c05: the upgrade to 5
// ---------------------------------------------------------------------------------------------

/// 02 `change_password_and_rotate`: "a vault below version 4 is first moved to the current
/// version, 5 since 2026-12-19 (01 §9), and a vault at 4 or 5 keeps its version"; 01 §9 "A vault
/// at 4 keeps its version through a key rotation; one below 4 lands on 5"; 01 §2 "ending at epoch
/// 1"; `change_password` alone never moves the version ("A save never changes a file's version").
#[test]
fn h22_c05_key_operations_by_starting_version() {
    let mut bad = vec![];
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 1 to 4 removed.
    for (fx, start) in [("v5-basic.vault", 5u16)] {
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

/// 01 §9 "Version 5 is the only format": "Every read brings each item to a normal form, which clamps and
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
// h22_c10..c13: write rules and importers by version
// ---------------------------------------------------------------------------------------------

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
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the half at 4 removed.
    {
        let mut v = V::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4());
        let d = v.device_id();
        let mut items = import_csv(csv, &CsvMapping::default(), d, M).unwrap();
        items.extend(import_1pux(&pux_with(PUX_LOGIN, "[]"), d, M).unwrap());
        for it in items {
            v.try_insert(it, M).unwrap();
        }
        let b = v.serialize();
        let ids = revs_in(&b);
        let o = indep::open_file(&b, P);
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

/// 03 §1.2 rotate_key: re-seal every attachment, "delete the old blobs"; 01 §9 "A vault at 4
/// keeps its version through a key rotation; one below 4 lands on 5"; 01 §2 "ending at epoch 1".
/// For a v3, a v4 and a v5 session holding attachments.
#[test]
fn h22_s02_rotate_key_with_attachments_by_version() {
    let mut bad = vec![];
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 3 and 4 removed.
    for (fx, start) in [("v5-basic.vault", 5u16)] {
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

/// Design §7 importers "imported fields and history get fresh ids"; at 4 the CLI import leaves
/// the version and the payload shape alone (01 §9 "a file below 5 keeps its payload shape").
#[test]
fn h22_k03_cli_import_by_version() {
    ensure_cli();
    let mut bad = vec![];
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the row at 4 removed.
    for fx in ["v5-basic.vault"] {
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

// ---------------------------------------------------------------------------------------------
// Second batch: events across an upgrade, the L-59 / L-60 fixes, legacy markers at 5, stamps
// ---------------------------------------------------------------------------------------------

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
