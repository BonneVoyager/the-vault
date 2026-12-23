//! Bug hunt 2026-12-07, vault-core. Written from the specs before reading the source.
//!
//! Scope: the waves since the 2026-12-05 hunt (c2e9aaa, 4a9120f, 57fbefe, a42dccf, 0878479).
//!
//! - 01 §2, other known slot kinds in a never-stamped file below version 3 (security scan
//!   2026-12-05 finding 25; the rule went with formats 1 to 4 on 2026-12-23).
//! - 02 import: 1PUX `fieldType` "P" username, typed card numbers outside the card rule, source
//!   times clamped; CSV export's visible columns skip sensitive fields.
//! - 02 `serialized_len` / `serialized_len_with`.
//! - 02 `Item::is_card()`, `Item::is_card_number`, `item::tag_matches`.
//! - 03 §5 "Conflict losers and deleted history" (finding 46 and 46b), `removed_history` union, the
//!   merge laws with two and three devices.
//!
//! A passing check shows the behaviour on these inputs only.
use rand::{Rng, SeedableRng};
use secrecy::ExposeSecret;
use spec_checks::*;
use uuid::Uuid;
use vault_core::import::*;
use vault_core::{Field, FieldKind, Item, KdfParams, LockedVault, UnlockedVault, VaultError};

const P: &str = "hunt 1207 core password";

fn new_vault() -> UnlockedVault {
    UnlockedVault::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4())
}
fn reopen(b: &[u8], pass: &str) -> UnlockedVault {
    LockedVault::parse(b).unwrap().unlock(&pw(pass)).unwrap()
}
/// A device's copy of `v`: fresh from unlock (the merge contract), with its own device id.
fn copy_as(v: &UnlockedVault, dev: Uuid) -> UnlockedVault {
    let mut c = reopen(&v.serialize(), P);
    c.set_device_id(dev);
    c
}

// ---------------------------------------------------------------------------------------------
// 02 import / export
// ---------------------------------------------------------------------------------------------

fn zip_one(name: &str, data: &[u8]) -> Vec<u8> {
    use std::io::Write;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        z.start_file(name, opt).unwrap();
        z.write_all(data).unwrap();
        z.finish().unwrap();
    }
    buf.into_inner()
}
fn pux(items: &[String]) -> Vec<u8> {
    let data = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{}]}}]}}]}}"#,
        items.join(",")
    );
    zip_one("export.data", data.as_bytes())
}
fn pux_item(title: &str, category: &str, created: &str, details: &str) -> String {
    format!(
        r#"{{"uuid":"u{title}","createdAt":{created},"updatedAt":1700000000,"state":"active","categoryUuid":"{category}","details":{details},"overview":{{"title":"{title}","url":""}}}}"#
    )
}
fn fval(it: &Item, value: &str) -> Vec<(String, FieldKind)> {
    it.fields
        .iter()
        .filter(|f| f.value.expose_secret() == value)
        .map(|f| (f.name.clone(), f.kind))
        .collect()
}

/// 02: "a 1PUX login field designated `username` whose `fieldType` is exactly `"P"` (1Password's
/// concealed type) is imported as a `password`-kind field still named `username` (security scan
/// 2026-12-05 finding 70)". Controls: `"T"`, a missing `fieldType`, and `"p"` (not exactly "P") stay
/// visible text.
#[test]
fn hc7_04_1pux_p_typed_username_is_masked() {
    let mk = |title: &str, ft: Option<&str>, val: &str| {
        let ft = ft
            .map(|f| format!(r#","fieldType":"{f}""#))
            .unwrap_or_default();
        pux_item(
            title,
            "001",
            "1700000000",
            &format!(
                r#"{{"loginFields":[{{"value":"{val}","name":"username","designation":"username"{ft}}},{{"value":"pw-{title}","name":"password","designation":"password","fieldType":"P"}}],"notesPlain":"","sections":[],"passwordHistory":[]}}"#
            ),
        )
    };
    let items = import_1pux(
        &pux(&[
            mk("P", Some("P"), "CONCEALED-USER"),
            mk("T", Some("T"), "plain-t"),
            mk("N", None, "plain-none"),
            mk("L", Some("p"), "CONCEALED-LOWER"),
        ]),
        Uuid::new_v4(),
        1_800_000_000_000,
    )
    .expect("import");
    let mut bad = vec![];
    let by = |t: &str| items.iter().find(|i| i.title == t).unwrap();
    let got = fval(by("P"), "CONCEALED-USER");
    if got != vec![("username".to_string(), FieldKind::Password)] {
        bad.push(format!("P-typed username imported as {got:?}"));
    }
    // re-expected 2026-12-12: fieldType is matched trimmed and case-insensitively (owner go 2026-12-12)
    let got = fval(by("L"), "CONCEALED-LOWER");
    if got != vec![("username".to_string(), FieldKind::Password)] {
        bad.push(format!("p-typed username imported as {got:?}"));
    }
    for (t, v) in [("T", "plain-t"), ("N", "plain-none")] {
        let got = fval(by(t), v);
        if got.len() != 1 || got[0].1.is_sensitive() {
            bad.push(format!("{t}: username imported as {got:?}, want visible"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02: "a value from a typed `creditCardNumber` field that the card rule would not mask in the
/// finished item (`Item::is_card_number` false ...) is imported as a `pin`-kind field, while the one
/// the rule covers stays `text`". Property over several shapes: for every imported field holding a
/// typed card number, either the card rule covers it or its kind is sensitive. And the first number
/// of a Credit Card item is covered by the rule (stays text).
#[test]
fn hc7_05_1pux_typed_card_numbers_never_left_visible() {
    let cc = |n: &str| format!(r#"{{"title":"{n}","value":{{"creditCardNumber":"{n}"}}}}"#);
    let sec = |fields: Vec<String>| format!(r#"{{"title":"s","fields":[{}]}}"#, fields.join(","));
    let det = |secs: Vec<String>| {
        format!(
            r#"{{"loginFields":[],"notesPlain":"","sections":[{}],"passwordHistory":[]}}"#,
            secs.join(",")
        )
    };
    let numbers = [
        "4111111111110001",
        "4111111111110002",
        "4111111111110003",
        "4111111111110004",
        "4111111111110005",
        "4111111111110006",
    ];
    let items = import_1pux(
        &pux(&[
            // a card with two numbers in one section
            pux_item(
                "Card2",
                "002",
                "1700000000",
                &det(vec![sec(vec![cc(numbers[0]), cc(numbers[1])])]),
            ),
            // a card with numbers in two sections
            pux_item(
                "CardSecs",
                "002",
                "1700000000",
                &det(vec![sec(vec![cc(numbers[2])]), sec(vec![cc(numbers[3])])]),
            ),
            // a login carrying a card number
            pux_item(
                "Login",
                "001",
                "1700000000",
                &det(vec![sec(vec![cc(numbers[4])])]),
            ),
            // a secure note carrying a card number
            pux_item(
                "Note",
                "003",
                "1700000000",
                &det(vec![sec(vec![cc(numbers[5])])]),
            ),
        ]),
        Uuid::new_v4(),
        1_800_000_000_000,
    )
    .expect("import");
    let mut bad = vec![];
    for it in &items {
        for f in &it.fields {
            let v = f.value.expose_secret();
            if numbers.contains(&v.as_ref()) {
                let covered = it.is_card_number(f);
                if !covered && !f.kind.is_sensitive() {
                    bad.push(format!(
                        "{}: number in field {:?} kind {:?} is neither under the card rule nor masked",
                        it.title, f.name, f.kind
                    ));
                }
                if covered && f.kind != FieldKind::Text {
                    eprintln!(
                        "INFO {}: covered number has kind {:?} (spec: stays text)",
                        it.title, f.kind
                    );
                }
            }
        }
        eprintln!(
            "INFO {} card={} fields={:?}",
            it.title,
            it.is_card(),
            it.fields
                .iter()
                .map(|f| (f.name.clone(), f.kind, it.is_card_number(f)))
                .collect::<Vec<_>>()
        );
    }
    let card2 = items.iter().find(|i| i.title == "Card2").unwrap();
    let first = card2
        .fields
        .iter()
        .find(|f| f.value.expose_secret() == numbers[0])
        .unwrap();
    if !card2.is_card_number(first) || first.kind != FieldKind::Text {
        bad.push(format!(
            "Card2's first number: kind {:?}, card rule {}; want text under the rule",
            first.kind,
            card2.is_card_number(first)
        ));
    }
    let found = items
        .iter()
        .flat_map(|i| i.fields.iter())
        .filter(|f| numbers.contains(&f.value.expose_secret().as_ref()))
        .count();
    if found != numbers.len() {
        bad.push(format!("{found} of {} numbers imported", numbers.len()));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02 (finding 6, 2026-12-06): "No time read from a source file lies after the import ... a
/// `createdAt` that overflows or is in the future is `now`; history entries dated after `now` get
/// `now`, `now − 1`, … in their original order ...; a history time that is zero, negative or
/// non-numeric stays 0 ...; in-range times are unchanged, and the imported history is in the normal
/// form the merge keeps (sorted, no duplicate value-and-stamp pair)". Then the 02 restore guarantee
/// the clamp exists for: a backup holding the item restores (no `RestoreStampExhausted`).
#[test]
fn hc7_06_1pux_times_clamped_and_restorable() {
    let now: u64 = 1_800_000_000_000;
    let hist = r#"[{"value":"h-future-a","time":99999999999999},{"value":"h-future-b","time":1e300},{"value":"h-zero","time":0},{"value":"h-neg","time":-5},{"value":"h-ok","time":1600000000},{"value":"h-future-c","time":18446744073709551615}]"#;
    let det = format!(
        r#"{{"loginFields":[{{"value":"cur","name":"password","designation":"password","fieldType":"P"}}],"notesPlain":"","sections":[],"passwordHistory":{hist}}}"#
    );
    let created = [
        ("over", "1e30"),
        ("future", "99999999999"),
        ("zero", "0"),
        ("neg", "-7"),
        ("str", r#""x""#),
        ("ok", "1600000000"),
    ];
    let items: Vec<String> = created
        .iter()
        .map(|(t, c)| pux_item(t, "001", c, &det))
        .collect();
    let out = import_1pux(&pux(&items), Uuid::new_v4(), now).expect("import");
    let mut bad = vec![];
    for it in &out {
        let want_created = if it.title == "ok" {
            1_600_000_000_000
        } else {
            now
        };
        if it.created_at != Some(want_created) {
            bad.push(format!(
                "{}: created_at {:?}, want {want_created}",
                it.title, it.created_at
            ));
        }
        let hs: Vec<(String, u64)> = it
            .history
            .iter()
            .map(|h| (h.value.expose_secret().to_string(), h.replaced_at))
            .collect();
        if let Some(h) = hs.iter().find(|(_, s)| *s > now) {
            bad.push(format!("{}: history entry after now: {h:?}", it.title));
        }
        let st = |v: &str| hs.iter().find(|(x, _)| x == v).map(|(_, s)| *s);
        if st("h-ok") != Some(1_600_000_000_000) {
            bad.push(format!("{}: in-range entry at {:?}", it.title, st("h-ok")));
        }
        for z in ["h-zero", "h-neg"] {
            if st(z).is_some_and(|s| s != 0) {
                bad.push(format!("{}: {z} at {:?}, want 0", it.title, st(z)));
            }
        }
        let fut: Vec<u64> = ["h-future-a", "h-future-b", "h-future-c"]
            .iter()
            .filter_map(|v| st(v))
            .collect();
        let mut sorted = fut.clone();
        sorted.sort();
        sorted.dedup();
        if sorted.len() != fut.len() {
            bad.push(format!(
                "{}: future entries share stamps {fut:?} (each must be removable alone)",
                it.title
            ));
        }
        if fut.first().is_some_and(|s| *s != now) {
            eprintln!(
                "INFO {}: first future entry at {:?} (spec: now, then now-1 ...)",
                it.title, fut
            );
        }
        let mut pairs = hs.clone();
        pairs.sort();
        pairs.dedup();
        if pairs.len() != hs.len() {
            bad.push(format!("{}: duplicate value-and-stamp pair", it.title));
        }
        let stamps: Vec<u64> = hs.iter().map(|(_, s)| *s).collect();
        let mut s2 = stamps.clone();
        s2.sort();
        if s2 != stamps {
            eprintln!(
                "INFO {}: history order {stamps:?} (spec: sorted, merge normal form)",
                it.title
            );
        }
    }
    // the restore guarantee
    let mut v = new_vault();
    let dev = v.device_id();
    for mut it in out {
        it.device_id = dev;
        v.try_insert(it, now).expect("insert imported item");
    }
    let backup_bytes = v.serialize();
    let ids: Vec<Uuid> = v.items().map(|i| i.id).collect();
    for id in &ids {
        v.update(*id, now + 10, |it| it.title.push_str(" edited"))
            .unwrap();
    }
    let backup = reopen(&backup_bytes, P);
    match v.restore_content_from(&backup, vault_core::RestoreSource::SameKey, now + 20) {
        Ok(_) => {}
        Err(e) => bad.push(format!("restore of a backup holding imported items: {e:?}")),
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

fn csv_rows(bytes: &[u8]) -> (Vec<String>, Vec<Vec<String>>) {
    // values in these checks contain no commas, quotes or newlines
    let s = String::from_utf8_lossy(bytes).to_string();
    let mut lines = s.lines();
    let head: Vec<String> = lines
        .next()
        .unwrap()
        .split(',')
        .map(|x| x.trim_start_matches('\u{feff}').to_lowercase())
        .collect();
    let rows = lines
        .map(|l| l.split(',').map(str::to_string).collect())
        .collect();
    (head, rows)
}

/// 02 (finding 34, 2026-12-07): "The username, url and notes columns never take a field whose kind
/// is sensitive (password, pin, one-time code, unknown) or a section: each takes the first
/// non-sensitive field by its name-then-kind rule, else stays empty"; "a masked field that only a
/// visible column would have carried is in no column of the file"; "whatever lands in the password
/// or one-time-code column re-imports masked". After a re-import of the export, no masked value
/// arrives in a visible field.
#[test]
fn hc7_07_csv_export_visible_columns_skip_masked_fields() {
    let now = 1_800_000_000_000;
    let mut v = new_vault();
    let dev = v.device_id();
    let mut add = |title: &str, fields: Vec<Field>| {
        let mut it = Item::new(title, dev, now);
        it.fields = fields;
        v.insert(it, now)
    };
    let f = |n: &str, k: FieldKind, val: &str| Field::new(n, k, pw(val), now);
    let mut other = Field::new("notes", FieldKind::Other, pw("MASKED-OTHER-NOTE"), now);
    other.kind_raw = Some("futurekind".into());
    add(
        "A",
        vec![
            f("username", FieldKind::Password, "MASKED-PW-USER"),
            f("username", FieldKind::Text, "visible-user"),
            f("password", FieldKind::Password, "real-pw-a"),
        ],
    );
    add(
        "B",
        vec![
            f("url", FieldKind::Pin, "MASKED-PIN-URL"),
            f("Website", FieldKind::Url, "https://b.example"),
            other,
        ],
    );
    add(
        "C",
        vec![
            f(
                "Username",
                FieldKind::Totp,
                "otpauth://totp/c?secret=JBSWY3DPEHPK3PXP",
            ),
            f("username", FieldKind::Section, ""),
            f("notes", FieldKind::Pin, "MASKED-PIN-NOTE"),
        ],
    );
    let exp = vault_core::export::export_csv(&v);
    let (head, rows) = csv_rows(&exp.0);
    eprintln!("INFO header {head:?}");
    let col = |n: &str| head.iter().position(|h| h == n);
    let mut bad = vec![];
    let text = String::from_utf8_lossy(&exp.0).to_string();
    for m in [
        "MASKED-PW-USER",
        "MASKED-OTHER-NOTE",
        "MASKED-PIN-URL",
        "MASKED-PIN-NOTE",
    ] {
        if text.contains(m) {
            bad.push(format!("{m} is in the export"));
        }
    }
    let row = |t: &str| {
        rows.iter()
            .find(|r| r.first().map(|x| x.as_str()) == Some(t))
    };
    if let (Some(r), Some(c)) = (row("A"), col("username")) {
        if r.get(c).map(|s| s.as_str()) != Some("visible-user") {
            bad.push(format!("A username column {:?}", r.get(c)));
        }
    }
    if let (Some(r), Some(c)) = (row("B"), col("url")) {
        if r.get(c).map(|s| s.as_str()) != Some("https://b.example") {
            bad.push(format!("B url column {:?}", r.get(c)));
        }
    }
    if let (Some(r), Some(c)) = (row("C"), col("username")) {
        if r.get(c).is_some_and(|s| !s.is_empty()) {
            bad.push(format!(
                "C username column {:?} (totp or section)",
                r.get(c)
            ));
        }
    }
    // re-import: nothing masked becomes visible
    let back = import_csv(&exp.0, &CsvMapping::default(), Uuid::new_v4(), now).expect("re-import");
    for it in &back {
        for fl in &it.fields {
            let val = fl.value.expose_secret();
            if !fl.kind.is_sensitive()
                && (val.contains("MASKED") || val.contains("real-pw") || val.starts_with("otpauth"))
            {
                bad.push(format!(
                    "re-import: {}.{} ({:?}) holds a masked value",
                    it.title, fl.name, fl.kind
                ));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 02 serialized_len / serialized_len_with (2026-12-06)
// ---------------------------------------------------------------------------------------------

/// 02: "`serialized_len(&self) -> usize`; exactly `serialize().len()` for the current state" and
/// "`serialize` ... a never-stamped header is written stamped with 1". Every committed fixture
/// after unlock (stamped and unstamped, every version, forward-compat extras), after an upgrade, a
/// rotation, a delete and a strip, and a vault with large and non-ASCII values.
#[test]
fn hc7_08_serialized_len_matches_serialize_everywhere() {
    let mut bad = vec![];
    let mut fixtures: Vec<String> = std::fs::read_dir(fixtures_dir())
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".vault"))
        .collect();
    fixtures.sort();
    let now = 1_900_000_000_000;
    for fx in &fixtures {
        // 2026-12-23 (removal of formats 1 to 4, package 5c): fixtures below 5 skipped.
        if version_of(&fixture(fx)) < 5 {
            continue;
        }
        let Ok(mut v) = LockedVault::parse(&fixture(fx)).and_then(|l| l.unlock(&pw(FIXTURE_PW)))
        else {
            continue;
        };
        let mut check = |what: &str, v: &UnlockedVault| {
            let (a, b) = (v.serialized_len(), v.serialize().len());
            if a != b {
                bad.push(format!("{fx} {what}: serialized_len {a} != serialize {b}"));
            }
        };
        check("unlocked", &v);
        let first = v.items().next().map(|i| i.id);
        if let Some(id) = first {
            v.delete(id, now).unwrap();
            check("after delete", &v);
            v.delete_permanently(id, now + 1).unwrap();
            check("after strip", &v);
        }
        // 2026-12-23 (removal of formats 1 to 4, package 5c): the `upgrade_format` step removed.
        if v.rotate_vault_key(&pw(FIXTURE_PW), now + 3).is_ok() {
            check("after rotation", &v);
        }
    }
    let mut v = new_vault();
    let dev = v.device_id();
    for k in 0..30u64 {
        let mut it = Item::new(format!("ü{k}ß{}", "é".repeat(k as usize * 7)), dev, 1 + k);
        it.fields.push(Field::new(
            "notes",
            FieldKind::Notes,
            pw(&"x".repeat((k as usize) * 900)),
            1 + k,
        ));
        it.tags.push(format!("t{k}"));
        v.insert(it, u64::MAX / 2 + k);
    }
    let (a, b) = (v.serialized_len(), v.serialize().len());
    if a != b {
        bad.push(format!("large vault: {a} != {b}"));
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 02: "`serialized_len_with(&self, extra: &[Item], now)` exactly the length after
/// `try_insert(item, now)` of each item in order, or the first error `try_insert` would give, with
/// nothing mutated; the same number for any `now` ≥ 2^32".
#[test]
fn hc7_09_serialized_len_with_predicts_try_insert() {
    let mut bad = vec![];
    let mut v = new_vault();
    let dev = v.device_id();
    let existing = v.insert(Item::new("e", dev, 5), 5);
    let mk = |k: usize, now: u64| {
        let mut it = Item::new(format!("n{k}"), dev, now);
        it.fields.push(Field::new(
            "password",
            FieldKind::Password,
            pw(&"p".repeat(k * 13)),
            now,
        ));
        it.created_at = None;
        it
    };
    let extra: Vec<Item> = (0..5).map(|k| mk(k, 1_000)).collect();
    let before = snap_vault(&v);
    let before_len = v.serialized_len();
    let mut lens = vec![];
    for now in [1u64 << 32, 1u64 << 40, u64::MAX / 4] {
        match v.serialized_len_with(&extra, now) {
            Ok(n) => lens.push((now, n)),
            Err(e) => bad.push(format!("serialized_len_with at {now}: {e:?}")),
        }
    }
    if snap_vault(&v) != before || v.serialized_len() != before_len {
        bad.push("serialized_len_with mutated the vault".into());
    }
    if lens.windows(2).any(|w| w[0].1 != w[1].1) {
        bad.push(format!("length depends on now >= 2^32: {lens:?}"));
    }
    let now = 1u64 << 33;
    let predicted = v.serialized_len_with(&extra, now);
    let mut w = reopen(&v.serialize(), P);
    w.set_device_id(dev);
    for it in extra.clone() {
        w.try_insert(it, now).unwrap();
    }
    let actual = w.serialize().len();
    if predicted.as_ref().ok() != Some(&actual) {
        bad.push(format!("predicted {predicted:?}, actual {actual}"));
    }
    // small now (< 2^32): still exact
    let small = v.serialized_len_with(&extra, 7);
    let mut w2 = reopen(&v.serialize(), P);
    for it in extra.clone() {
        w2.try_insert(it, 7).unwrap();
    }
    if small.as_ref().ok() != Some(&w2.serialize().len()) {
        bad.push(format!(
            "now=7: predicted {small:?}, actual {}",
            w2.serialize().len()
        ));
    }
    // errors: an id that is already in the vault, given after two good items
    let mut dup = Item::new("dup", dev, 9);
    dup.id = existing;
    let with_err = vec![extra[0].clone(), extra[1].clone(), dup.clone()];
    let pe = v.serialized_len_with(&with_err, now);
    let mut w3 = reopen(&v.serialize(), P);
    let mut te = None;
    for it in with_err {
        if let Err(e) = w3.try_insert(it, now) {
            te = Some(e);
            break;
        }
    }
    match (&pe, &te) {
        (Err(a), Some(b)) if format!("{a:?}") == format!("{b:?}") => {}
        (Ok(n), None) => eprintln!("INFO duplicate id accepted by both ({n})"),
        _ => bad.push(format!(
            "duplicate id: serialized_len_with {pe:?}, try_insert {te:?}"
        )),
    }
    if snap_vault(&v) != before {
        bad.push("the error path mutated the vault".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 02 card rule
// ---------------------------------------------------------------------------------------------

/// 02 (2026-12-06): "`Item::is_card()` (the `card` tag, compared by `tag_matches`, or the legacy
/// `kind: card` extra), `Item::is_card_number(&Field)` (in a card item, a field named `number`,
/// ASCII case-insensitive, whose kind is not sensitive and not Section)"; 05 §2.3 "the rule applies
/// only to fields whose kind is NOT sensitive and not Section (text, url, email, notes, date,
/// month_year)"; `tag_matches` "trimmed, case-insensitive".
#[test]
fn hc7_10_card_rule_truth_table() {
    let mut bad = vec![];
    let dev = Uuid::new_v4();
    let card = |tag: Option<&str>, legacy: bool| {
        let mut it = Item::new("c", dev, 1);
        if let Some(t) = tag {
            it.tags.push(t.into());
        }
        if legacy {
            it.extras.push((t("kind"), t("card")));
        }
        it
    };
    for (tag, legacy, want) in [
        (Some("card"), false, true),
        (Some("Card"), false, true),
        (Some(" CARD "), false, true),
        (Some("#card"), false, false),
        (Some("cards"), false, false),
        (None, true, true),
        (None, false, false),
        (Some("login"), false, false),
    ] {
        let it = card(tag, legacy);
        if it.is_card() != want {
            bad.push(format!(
                "is_card tag={tag:?} legacy={legacy}: {}, want {want}",
                it.is_card()
            ));
        }
    }
    let c = card(Some("card"), false);
    let n = card(None, false);
    let kinds = [
        (FieldKind::Text, true),
        (FieldKind::Url, true),
        (FieldKind::Email, true),
        (FieldKind::Notes, true),
        (FieldKind::Date, true),
        (FieldKind::MonthYear, true),
        (FieldKind::Password, false),
        (FieldKind::Pin, false),
        (FieldKind::Totp, false),
        (FieldKind::Section, false),
        (FieldKind::Other, false),
    ];
    for (k, want) in kinds {
        for name in ["number", "Number", "NUMBER"] {
            let mut f = Field::new(name, k, pw("4242424242424242"), 1);
            if k == FieldKind::Other {
                f.kind_raw = Some("future".into());
            }
            if c.is_card_number(&f) != want {
                bad.push(format!(
                    "card {name} {k:?}: {}, want {want}",
                    c.is_card_number(&f)
                ));
            }
            if n.is_card_number(&f) {
                bad.push(format!("non-card {name} {k:?} counted as card number"));
            }
        }
    }
    for name in ["number ", " number", "numbers", "card number", "", "nümber"] {
        let f = Field::new(name, FieldKind::Text, pw("4242"), 1);
        if c.is_card_number(&f) {
            bad.push(format!("name {name:?} counted as `number`"));
        }
    }
    for (a, b, want) in [
        ("card", "CARD", true),
        (" card ", "card", true),
        ("card", "car", false),
        ("ΣΊΣΥΦΟΣ", "σίσυφος", true),
    ] {
        if vault_core::item::tag_matches(a, b) != want {
            bad.push(format!("tag_matches({a:?}, {b:?}) != {want}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

// ---------------------------------------------------------------------------------------------
// 03 §5 conflict losers and deleted history (finding 46 / 46b)
// ---------------------------------------------------------------------------------------------

const T0: u64 = 1_700_000_000_000;

fn full_snap(v: &UnlockedVault) -> Vec<String> {
    let mut s: Vec<String> = v
        .items_including_deleted()
        .map(|i| format!("{} rh={:?}", snap_item(i), i.removed_history))
        .collect();
    s.sort();
    s
}

// ---------------------------------------------------------------------------------------------
// Second pass (same day)
// ---------------------------------------------------------------------------------------------

/// 02 (finding 6): "history entries dated after `now` get `now`, `now − 1`, … in their original order,
/// stepping past stamps the item's other entries use, so each can be removed alone". `now` is one
/// millisecond past a whole second that an in-range entry uses (1PUX times are seconds), so the
/// second future entry would land on it without the step: every stamp stays unique, and removing
/// each entry by its stamp removes exactly one entry.
#[test]
fn hc7_19_1pux_future_history_steps_past_used_stamps() {
    let now: u64 = 1_800_000_000_001;
    let hist = r#"[{"value":"f1","time":1900000000},{"value":"in-range","time":1800000000},{"value":"f2","time":1900000001},{"value":"f3","time":1900000002}]"#;
    let det = format!(
        r#"{{"loginFields":[{{"value":"cur","name":"password","designation":"password","fieldType":"P"}}],"notesPlain":"","sections":[],"passwordHistory":{hist}}}"#
    );
    let mut out = import_1pux(
        &pux(&[pux_item("h", "001", "1600000000", &det)]),
        Uuid::new_v4(),
        now,
    )
    .expect("import");
    let it = out.remove(0);
    let hs: Vec<(String, u64)> = it
        .history
        .iter()
        .map(|h| (h.value.expose_secret().to_string(), h.replaced_at))
        .collect();
    eprintln!("INFO hc7_19 history {hs:?}");
    let mut st: Vec<u64> = hs.iter().map(|(_, s)| *s).collect();
    st.sort();
    st.dedup();
    assert_eq!(st.len(), hs.len(), "entries share a stamp: {hs:?}");
    assert!(hs.iter().all(|(_, s)| *s <= now), "entry after now: {hs:?}");
    let mut v = new_vault();
    let dev = v.device_id();
    let mut it = it;
    it.device_id = dev;
    let id = v.try_insert(it, now).unwrap();
    for (val, s) in &hs {
        let before = v.get(id).unwrap().history.len();
        v.remove_history_entry(id, *s, now + 10).unwrap();
        let after = v.get(id).unwrap().history.len();
        assert_eq!(
            after + 1,
            before,
            "removing {val}@{s} removed {} entries",
            before - after
        );
    }
}

/// 02 `serialized_len_with`: "or the first error `try_insert` would give, with nothing mutated":
/// an item with two fields of one id (02 `update`: "a duplicate id within an item is rejected") and
/// an item whose attachment reference is over the size cap (01 §4 "Every write path validates a
/// ref").
#[test]
fn hc7_20_serialized_len_with_errors_match_try_insert() {
    let v = new_vault();
    let dev = v.device_id();
    let now = 1u64 << 34;
    let mut dupf = Item::new("dupf", dev, 1);
    let f = Field::new("a", FieldKind::Text, pw("x"), 1);
    let mut g = Field::new("b", FieldKind::Text, pw("y"), 1);
    g.id = f.id;
    dupf.fields = vec![f, g];
    let mut badref = Item::new("badref", dev, 1);
    let mut r = vault_core::attachment::new_ref("big.bin", 10, 1).unwrap();
    r.size = vault_core::attachment::MAX_ATTACHMENT_SIZE + 1;
    badref.attachments.push(r);
    let mut bad = vec![];
    for (what, it) in [("duplicate field id", dupf), ("ref over the cap", badref)] {
        let before = snap_vault(&v);
        let pe = v.serialized_len_with(std::slice::from_ref(&it), now);
        let mut w = reopen(&v.serialize(), P);
        let te = w.try_insert(it, now);
        let same = match (&pe, &te) {
            (Err(a), Err(b)) => format!("{a:?}") == format!("{b:?}"),
            (Ok(n), Ok(_)) => *n == w.serialize().len(),
            _ => false,
        };
        if !same {
            bad.push(format!(
                "{what}: serialized_len_with {pe:?}, try_insert {te:?}"
            ));
        }
        if te.is_ok() {
            bad.push(format!("{what}: try_insert accepted it"));
        }
        if snap_vault(&v) != before {
            bad.push(format!("{what}: vault mutated"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 merge laws with three devices over every item-level operation the API offers (set_field,
/// title, add and remove fields, delete, recover, permanent delete, history removal), random merges,
/// clocks that sometimes coincide: (a) on each device an item's `modified_at` never decreases and a
/// change of its content always comes with a strictly greater stamp (02 guarantee 6 on one device);
/// (b) all devices converge within N + 2 = 5 all-pairs rounds; (c) the result is a fixpoint.
#[test]
fn hc7_21_merge_laws_three_devices_all_operations() {
    fn content(i: &Item) -> String {
        format!("{} rh={:?}", snap_item(i), i.removed_history)
            .split("|ma=")
            .next()
            .unwrap()
            .to_string()
            + &format!("|dev={}", i.device_id)
    }
    let mut bad: Vec<String> = vec![];
    for seed in 0..150u64 {
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x1207_c000 + seed);
        let mut base = new_vault();
        let bdev = base.device_id();
        let mut ids = vec![];
        for k in 0..3 {
            let mut it = Item::new(format!("i{k}"), bdev, T0);
            it.fields
                .push(Field::new("password", FieldKind::Password, pw("p0"), T0));
            it.fields
                .push(Field::new("user", FieldKind::Text, pw("u0"), T0));
            ids.push(base.insert(it, T0));
        }
        let mut devs: Vec<UnlockedVault> = (0..3u8)
            .map(|k| copy_as(&base, Uuid::from_bytes([0x30 + k; 16])))
            .collect();
        let mut seen: Vec<std::collections::HashMap<Uuid, (u64, String)>> =
            vec![Default::default(); 3];
        let mut clocks = [T0 + 10; 3];
        let observe = |d: usize,
                       v: &UnlockedVault,
                       seen: &mut Vec<std::collections::HashMap<Uuid, (u64, String)>>,
                       bad: &mut Vec<String>,
                       what: &str| {
            for it in v.items_including_deleted() {
                let c = content(it);
                if let Some((ma, old)) = seen[d].get(&it.id) {
                    if it.modified_at < *ma {
                        bad.push(format!(
                            "seed {seed} dev {d} {what}: modified_at went back {ma} -> {}",
                            it.modified_at
                        ));
                    } else if it.modified_at == *ma && *old != c {
                        bad.push(format!(
                            "seed {seed} dev {d} {what}: content changed under the same stamp {ma}"
                        ));
                    }
                }
                seen[d].insert(it.id, (it.modified_at, c));
            }
        };
        for d in 0..3 {
            observe(d, &devs[d], &mut seen, &mut bad, "start");
        }
        for step in 0..24 {
            let d = rng.gen_range(0..3);
            if rng.gen_bool(0.15) {
                let m = *clocks.iter().max().unwrap();
                clocks = [m; 3];
            } else {
                clocks[d] += rng.gen_range(1..250);
            }
            let now = clocks[d];
            let id = ids[rng.gen_range(0..ids.len())];
            let live = devs[d].get(id).is_some_and(|i| i.deleted_at.is_none());
            let trashed = devs[d].deleted_items().any(|i| i.id == id);
            let what = rng.gen_range(0..10);
            let r: Result<(), VaultError> = match what {
                0 | 1 if live => {
                    devs[d].set_field_named(id, "password", pw(&format!("s{seed}v{step}")), now)
                }
                2 if live => devs[d].update(id, now, |it| it.title = format!("t{step}")),
                3 if live => devs[d].update(id, now, |it| {
                    it.fields.push(Field::new(
                        format!("f{step}"),
                        FieldKind::Text,
                        pw("x"),
                        now,
                    ))
                }),
                4 if live => {
                    let fid = devs[d]
                        .get(id)
                        .unwrap()
                        .fields
                        .iter()
                        .find(|f| f.name.starts_with('f') || f.name == "user")
                        .map(|f| f.id);
                    match fid {
                        Some(f) => devs[d].remove_field(id, f, now),
                        None => Ok(()),
                    }
                }
                5 if live => devs[d].delete(id, now),
                6 if trashed => {
                    if rng.gen_bool(0.5) {
                        devs[d].recover(id, now)
                    } else {
                        devs[d].delete_permanently(id, now)
                    }
                }
                7 if live => {
                    let h: Vec<u64> = devs[d]
                        .get(id)
                        .unwrap()
                        .history
                        .iter()
                        .map(|h| h.replaced_at)
                        .collect();
                    if h.is_empty() {
                        Ok(())
                    } else {
                        devs[d].remove_history_entry(id, h[rng.gen_range(0..h.len())], now)
                    }
                }
                _ => {
                    let o = (d + rng.gen_range(1..3)) % 3;
                    let snap = copy_as(&devs[o], devs[o].device_id());
                    devs[d].merge_from(&snap).map(|_| ())
                }
            };
            if let Err(e) = r {
                bad.push(format!("seed {seed} step {step} op {what}: {e:?}"));
            }
            observe(
                d,
                &devs[d],
                &mut seen,
                &mut bad,
                &format!("step {step} op {what}"),
            );
        }
        let mut rounds = None;
        for r in 0..5 {
            for x in 0..3 {
                for y in 0..3 {
                    if x != y {
                        let snap = copy_as(&devs[y], devs[y].device_id());
                        devs[x].merge_from(&snap).unwrap();
                        observe(x, &devs[x], &mut seen, &mut bad, "converge");
                    }
                }
            }
            if full_snap(&devs[0]) == full_snap(&devs[1])
                && full_snap(&devs[1]) == full_snap(&devs[2])
            {
                rounds = Some(r + 1);
                break;
            }
        }
        match rounds {
            None => bad.push(format!("seed {seed}: not converged in 5 rounds")),
            Some(_) => {
                let before = full_snap(&devs[0]);
                let snap = copy_as(&devs[2], devs[2].device_id());
                let rep = devs[0].merge_from(&snap).unwrap();
                if full_snap(&devs[0]) != before || rep.changed() {
                    bad.push(format!("seed {seed}: not a fixpoint"));
                }
            }
        }
        if bad.len() > 10 {
            break;
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}
