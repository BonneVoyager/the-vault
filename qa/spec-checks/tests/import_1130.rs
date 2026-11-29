//! Bug hunt 2026-11-30: 02 "import / export" sentences added on 2026-11-29 (security review
//! 2026-11-28 M-07/M-08 follow-up, L-42), written from the spec text before reading the source:
//! the CSV column cap and its pre-scan mirroring the reader's quoting rules, the `TooLarge` texts,
//! the widened masking rules (value rule on any kind except notes / one-time code / password;
//! the new 1PUX name rules), the one 10 000 cap over `loginFields` and section `fields`, counted
//! non-object elements, repeated JSON keys, and the first value entry in document order. A passing
//! check shows the behaviour on these inputs only.
use uuid::Uuid;
use vault_core::import::*;
use vault_core::*;

fn csv(b: &[u8]) -> Result<Vec<Item>, ImportError> {
    import_csv(b, &CsvMapping::default(), Uuid::new_v4(), 1)
}
fn pux1(b: &[u8]) -> Result<Vec<Item>, ImportError> {
    import_1pux(b, Uuid::new_v4(), 1)
}
fn desc(r: &Result<Vec<Item>, ImportError>) -> String {
    match r {
        Ok(v) => format!("Ok({} items)", v.len()),
        Err(e) => format!("Err({e}) / {e:?}"),
    }
}
fn too_large_text(r: &Result<Vec<Item>, ImportError>) -> Option<String> {
    match r {
        Err(e @ ImportError::TooLarge(..)) => Some(format!("{e}")),
        _ => None,
    }
}
fn zip1(data: &str) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        z.start_file("export.data", opt).unwrap();
        std::io::Write::write_all(&mut z, data.as_bytes()).unwrap();
        z.finish().unwrap();
    }
    buf.into_inner()
}
fn pux(items: &[String]) -> Vec<u8> {
    zip1(&format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{}]}}]}}]}}"#,
        items.join(",")
    ))
}
fn item(category: &str, overview_extra: &str, details: &str) -> String {
    format!(
        r#"{{"uuid":"u","createdAt":1700000000,"updatedAt":1700000000,"state":"active","categoryUuid":"{category}","details":{details},"overview":{{"title":"T"{overview_extra}}}}}"#
    )
}
fn section_fields(fields: &[(String, String)]) -> String {
    let fs: Vec<String> = fields
        .iter()
        .map(|(n, v)| format!(r#"{{"title":{n:?},"value":{v}}}"#))
        .collect();
    format!(
        r#"{{"sections":[{{"title":"S","fields":[{}]}}]}}"#,
        fs.join(",")
    )
}

/// 02: "A CSV record, header row included, may hold at most 1 000 columns, counted in one
/// allocation-free pass over the raw bytes with the reader's own quoting rules"; "`TooLarge` says
/// which limit was passed: ... "a CSV row has more than 1000 columns"; never file content". The
/// pre-scan "mirrors the csv reader as configured (a UTF-8 BOM skipped at offset 0 only; `,`
/// delimiter; `"` opening a field only at its start, `""` inside quotes a literal quote; no escape
/// or comment byte; `\r`, `\n` and `\r\n` end a record and blank lines produce none; a last record
/// without a newline still counts)".
#[test]
fn im01_csv_column_cap_and_quoting() {
    let row = |n: usize| {
        (0..n)
            .map(|k| format!("c{k}"))
            .collect::<Vec<_>>()
            .join(",")
    };
    // the default mapping needs these six columns; a wide header is them plus c6, c7, ...
    let hdr = "title,username,password,url,notes,totp";
    let wide = |n: usize| {
        let mut h = vec!["title", "username", "password", "url", "notes", "totp"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>();
        h.extend((6..n).map(|k| format!("c{k}")));
        h.join(",")
    };
    let mut bad = vec![];
    let cases: Vec<(&str, Vec<u8>, bool)> = vec![
        (
            "header 1000 columns",
            format!("{}\nt\n", wide(1000)).into_bytes(),
            true,
        ),
        (
            "header 1001 columns",
            format!("{}\nt\n", wide(1001)).into_bytes(),
            false,
        ),
        (
            "data row 1001 columns",
            format!("{hdr}\n{}\n", row(1001)).into_bytes(),
            false,
        ),
        (
            "last row 1001, no newline",
            format!("{hdr}\nt\n{}", row(1001)).into_bytes(),
            false,
        ),
        (
            "1001 after a lone CR",
            format!("{hdr}\rt\r{}", row(1001)).into_bytes(),
            false,
        ),
        (
            "1000 then 1000 split by CR",
            format!("{hdr}\r{}\r{}\r", row(1000), row(1000)).into_bytes(),
            true,
        ),
        (
            "quoted cell with 2000 commas",
            format!("{hdr}\n\"{}\",u\n", ",".repeat(2000)).into_bytes(),
            true,
        ),
        (
            "quoted cell with escaped quotes and commas",
            format!("{hdr}\n\"a\"\",{}\",u\n", ",".repeat(1500)).into_bytes(),
            true,
        ),
        (
            "quote mid-field does not open quoting (1001 columns)",
            format!("{hdr}\na\"b,{}\n", row(1000)).into_bytes(),
            false,
        ),
        (
            "BOM at offset 0 then 1000 columns",
            [
                b"\xef\xbb\xbf".as_slice(),
                format!("{}\nt\n", wide(1000)).as_bytes(),
            ]
            .concat(),
            true,
        ),
        (
            "blank lines between rows",
            format!("{hdr}\n\n\n\r\nt,u\n\n").into_bytes(),
            true,
        ),
        (
            "newline inside quotes then 1001 columns on the same record",
            format!("{hdr}\n\"multi\nline\",{}\n", row(1000)).into_bytes(),
            false,
        ),
    ];
    for (label, bytes, want_ok) in cases {
        let r = csv(&bytes);
        match (&r, want_ok) {
            (Ok(_), true) => {}
            (Err(_), false) => {
                let txt = too_large_text(&r);
                match txt {
                    Some(t) if t.contains("a CSV row has more than 1000 columns") => {
                        if t.contains("c999") || t.contains("c1000") {
                            bad.push(format!("{label}: message quotes file content: {t}"));
                        }
                    }
                    _ => bad.push(format!(
                        "{label}: {} (want TooLarge \"a CSV row has more than 1000 columns\")",
                        desc(&r)
                    )),
                }
            }
            _ => bad.push(format!("{label}: {}", desc(&r))),
        }
    }
    // a BOM not at offset 0 is data (the first row is then 1000 columns + a BOM-led cell)
    let late_bom = [format!("{hdr}\n").as_bytes(), b"\xef\xbb\xbft,u\n"].concat();
    match csv(&late_bom) {
        Ok(v) => {
            if !v.first().is_some_and(|i| i.title.starts_with('\u{feff}')) {
                eprintln!(
                    "INFO a BOM after offset 0 reads as title {:?}",
                    v.first().map(|i| i.title.clone())
                );
            }
        }
        Err(e) => bad.push(format!("late BOM: {e:?}")),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 02 `TooLarge` texts: "the item count", "the import is over its size budget of N MiB for the
/// imported vault content (reached after K items)", "an item holds more than 10000 fields", "an
/// item holds more than 1000 tags"; "never file content".
#[test]
fn im02_too_large_texts() {
    let mut bad = vec![];
    // budget: one 65 MiB-ish value split over cells; title cells carry a marker
    let big = "Z".repeat(1 << 20);
    let mut rows = String::from("title,username,password,url,notes,totp\n");
    for k in 0..70 {
        rows.push_str(&format!("secret-title-{k},{big},,,,\n"));
    }
    let r = csv(rows.as_bytes());
    match too_large_text(&r) {
        Some(t) => {
            let ok = t.contains("the import is over its size budget of 64 MiB for the imported vault content (reached after");
            if !ok || t.contains("secret-title") || t.contains("ZZZZ") {
                bad.push(format!("budget text: {t}"));
            }
        }
        None => bad.push(format!("budget: {}", desc(&r))),
    }
    // fields and tags caps through 1PUX
    let fields: Vec<(String, String)> = (0..10_001)
        .map(|k| (format!("secret-name-{k}"), r#"{"string":"v"}"#.to_string()))
        .collect();
    let r = pux1(&pux(&[item("001", "", &section_fields(&fields))]));
    match too_large_text(&r) {
        Some(t)
            if t.contains("an item holds more than 10000 fields") && !t.contains("secret-name") => {
        }
        _ => bad.push(format!("fields cap text: {}", desc(&r))),
    }
    let tags: Vec<String> = (0..1_000).map(|k| format!("\"secret-tag-{k}\"")).collect();
    let r = pux1(&pux(&[item(
        "001",
        &format!(r#","tags":[{}]"#, tags.join(",")),
        "{}",
    )]));
    match too_large_text(&r) {
        Some(t) if t.contains("an item holds more than 1000 tags") && !t.contains("secret-tag") => {
        }
        _ => bad.push(format!("tags cap text: {}", desc(&r))),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 02 masking: "a text field whose value starts with `otpauth://` ... becomes a `password`-kind
/// field in CSV and 1PUX; the value rule applies to a field of any kind except notes, one-time code
/// and password, so a URL-typed field holding such a link is covered, and notes stay plain by
/// design". CSV url and notes columns; 1PUX url, email and phone typed fields and a notes field.
#[test]
fn im03_value_rule_on_any_kind_but_notes() {
    let uri = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ";
    let mut bad = vec![];
    let r = csv(format!("title,username,password,url,notes,totp\nt,u,,{uri},{uri},\n").as_bytes());
    match r {
        Ok(v) => {
            for f in &v[0].fields {
                let s = secrecy::ExposeSecret::expose_secret(&f.value).clone();
                if s == uri {
                    let is_notes_col = f.name.eq_ignore_ascii_case("notes");
                    let want = if is_notes_col {
                        FieldKind::Notes
                    } else {
                        FieldKind::Password
                    };
                    if f.kind != want {
                        bad.push(format!(
                            "CSV column {:?} holding an otpauth URI: {:?} (want {want:?})",
                            f.name, f.kind
                        ));
                    }
                }
            }
        }
        Err(e) => bad.push(format!("CSV: {e:?}")),
    }
    let cases: Vec<(&str, String, FieldKind)> = vec![
        ("Link", format!(r#"{{"url":{uri:?}}}"#), FieldKind::Password),
        (
            "Mail",
            format!(r#"{{"email":{uri:?}}}"#),
            FieldKind::Password,
        ),
        (
            "Phone",
            format!(r#"{{"phone":{uri:?}}}"#),
            FieldKind::Password,
        ),
        (
            "Memo",
            format!(r#"{{"string":"  {}"}}"#, uri.to_uppercase()),
            FieldKind::Password,
        ),
    ];
    let fields: Vec<(String, String)> = cases
        .iter()
        .map(|(n, v, _)| (n.to_string(), v.clone()))
        .collect();
    let notes_item = item("003", "", &format!(r#"{{"notesPlain":{uri:?}}}"#));
    match pux1(&pux(&[
        item("001", "", &section_fields(&fields)),
        notes_item,
    ])) {
        Ok(v) => {
            for (n, _, want) in &cases {
                match v[0].fields.iter().find(|f| f.name == *n) {
                    Some(f) if f.kind == *want => {}
                    f => bad.push(format!("1PUX {n}: {:?} (want {want:?})", f.map(|f| f.kind))),
                }
            }
            let notes: Vec<FieldKind> = v[1]
                .fields
                .iter()
                .filter(|f| secrecy::ExposeSecret::expose_secret(&f.value).contains("otpauth"))
                .map(|f| f.kind)
                .collect();
            if notes.contains(&FieldKind::Password) {
                bad.push(format!(
                    "1PUX notesPlain with an otpauth URI masked: {notes:?} (notes stay plain)"
                ));
            }
        }
        Err(e) => bad.push(format!("1PUX: {e:?}")),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 02 masking, 1PUX name rules added 2026-11-29: "is exactly `otp`, ... has `tfa`, `two factor` or
/// `2 factor` together with `secret`, `seed`, `key`, `code` or `codes`, or has `recovery` or `backup`
/// followed by `code` or `codes`". Positives and near misses.
#[test]
fn im04_1pux_new_name_rules() {
    let s = r#"{"string":"abc"}"#.to_string();
    let cases: Vec<(&str, FieldKind)> = vec![
        ("OTP", FieldKind::Password),
        ("otp", FieldKind::Password),
        ("TFA secret", FieldKind::Password),
        ("tfa-code", FieldKind::Password),
        ("Two factor codes", FieldKind::Password),
        ("two-factor key", FieldKind::Password),
        ("2 factor seed", FieldKind::Password),
        ("Recovery codes", FieldKind::Password),
        ("recovery_code", FieldKind::Password),
        ("Backup code", FieldKind::Password),
        ("backup-codes", FieldKind::Password),
        // near misses
        ("photo", FieldKind::Text),
        ("otpx", FieldKind::Text),
        ("TFA", FieldKind::Text),
        ("two factor", FieldKind::Text),
        ("Recovery email", FieldKind::Text),
        ("Backup", FieldKind::Text),
        ("Zip code", FieldKind::Text),
        ("Backup location", FieldKind::Text),
    ];
    let fields: Vec<(String, String)> = cases
        .iter()
        .map(|(n, _)| (n.to_string(), s.clone()))
        .collect();
    let mut bad = vec![];
    match pux1(&pux(&[item("001", "", &section_fields(&fields))])) {
        Ok(v) => {
            for (n, want) in &cases {
                match v[0].fields.iter().find(|f| f.name == *n) {
                    Some(f) if f.kind == *want => {}
                    f => bad.push(format!(
                        "1PUX field {n:?}: {:?} (want {want:?})",
                        f.map(|f| f.kind)
                    )),
                }
            }
        }
        Err(e) => bad.push(format!("1PUX: {e:?}")),
    }
    // INFO only: "followed by" read as adjacency?
    let probe: Vec<(String, String)> = [
        "code backup",
        "backup verification code",
        "recovery phone code",
    ]
    .iter()
    .map(|n| (n.to_string(), s.clone()))
    .collect();
    if let Ok(v) = pux1(&pux(&[item("001", "", &section_fields(&probe))])) {
        let got: Vec<(String, FieldKind)> = v[0]
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.kind))
            .collect();
        eprintln!("INFO 'followed by' probes: {got:?}");
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 02 1PUX: "The elements of all `loginFields` and section `fields` lists of an item count toward
/// ONE cap of 10 000, whatever their type; ... tags at 1 000 (999 from the source ...); an element
/// that is not an object (a tag that is not a string) is counted and skipped without building
/// anything, and the import fails at the element that passes a cap."
#[test]
fn im05_1pux_shared_cap_and_counted_non_objects() {
    let mut bad = vec![];
    let login = |n: usize| {
        (0..n)
            .map(|k| format!(r#"{{"name":"l{k}","value":"v","fieldType":"T"}}"#))
            .collect::<Vec<_>>()
            .join(",")
    };
    let sect = |n: usize, extra: &str| {
        let mut fs: Vec<String> = (0..n)
            .map(|k| format!(r#"{{"title":"s{k}","value":{{"string":"v"}}}}"#))
            .collect();
        if !extra.is_empty() {
            fs.push(extra.to_string());
        }
        format!(r#"[{{"title":"S","fields":[{}]}}]"#, fs.join(","))
    };
    let mk = |l: usize, s: usize, extra: &str| {
        pux(&[item(
            "001",
            "",
            &format!(
                r#"{{"loginFields":[{}],"sections":{}}}"#,
                login(l),
                sect(s, extra)
            ),
        )])
    };
    for (label, f, want_ok) in [
        ("5 000 login + 5 000 section", mk(5_000, 5_000, ""), true),
        ("5 000 login + 5 001 section", mk(5_000, 5_001, ""), false),
        ("10 000 login + 1 section", mk(10_000, 1, ""), false),
        ("5 000 + 4 999 + one number", mk(5_000, 4_999, "7"), true),
        ("5 000 + 5 000 + one number", mk(5_000, 5_000, "7"), false),
        ("5 000 + 5 000 + one null", mk(5_000, 5_000, "null"), false),
    ] {
        let r = pux1(&f);
        let ok = r.is_ok();
        if ok != want_ok || (!ok && too_large_text(&r).is_none()) {
            bad.push(format!("{label}: {}", desc(&r)));
        }
    }
    let tags = |strings: usize, others: &str| {
        let mut t: Vec<String> = (0..strings).map(|k| format!("\"g{k}\"")).collect();
        if !others.is_empty() {
            t.push(others.to_string());
        }
        pux(&[item("001", &format!(r#","tags":[{}]"#, t.join(",")), "{}")])
    };
    for (label, f, want) in [
        ("998 strings + a number", tags(998, "5"), Some(999usize)),
        ("999 strings + a number", tags(999, "5"), None),
        ("999 strings + an object", tags(999, "{}"), None),
        (
            "1 string + 2 000 numbers",
            tags(1, &vec!["5"; 2_000].join(",")),
            None,
        ),
    ] {
        let r = pux1(&f);
        match (&r, want) {
            (Ok(v), Some(n)) if v[0].tags.len() == n => {}
            (Err(_), None) if too_large_text(&r).is_some() => {}
            _ => bad.push(format!(
                "tags {label}: {} ({:?} tags)",
                desc(&r),
                r.as_ref().ok().map(|v| v[0].tags.len())
            )),
        }
    }
    // INFO: where the source-element cap actually sits for non-string tags
    for (st, nums) in [
        (0usize, 999usize),
        (0, 1_000),
        (0, 1_001),
        (998, 2),
        (999, 1),
        (999, 2),
    ] {
        let r = pux1(&tags(st, &vec!["5"; nums].join(",")));
        eprintln!("INFO tags {st} strings + {nums} numbers: {}", desc(&r));
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// 02 1PUX: "A repeated JSON key takes its last value ...; a repeated `items`, `vaults` or
/// `accounts` also drops the items already converted from the earlier list"; "when its object ends
/// only the chosen entry survives, as text; the entry chosen is the first in document order".
#[test]
fn im06_1pux_repeated_keys_and_first_value_entry() {
    let mut bad = vec![];
    let i1 = item("001", "", "{}").replace(r#""title":"T""#, r#""title":"first""#);
    let i2 = item("001", "", "{}").replace(r#""title":"T""#, r#""title":"second""#);
    let i3 = item("001", "", "{}").replace(r#""title":"T""#, r#""title":"third""#);
    let titles = |r: &Result<Vec<Item>, ImportError>| -> Vec<String> {
        r.as_ref()
            .map(|v| v.iter().map(|i| i.title.clone()).collect())
            .unwrap_or_default()
    };
    let doc = format!(r#"{{"accounts":[{{"vaults":[{{"items":[{i1},{i2}],"items":[{i3}]}}]}}]}}"#);
    let r = pux1(&zip1(&doc));
    if titles(&r) != vec!["third"] {
        bad.push(format!("repeated items: {:?} / {}", titles(&r), desc(&r)));
    }
    let doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{i1}]}}],"vaults":[{{"items":[{i2}]}}]}}]}}"#
    );
    let r = pux1(&zip1(&doc));
    if titles(&r) != vec!["second"] {
        bad.push(format!("repeated vaults: {:?}", titles(&r)));
    }
    let doc = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{i1}]}}]}}],"accounts":[{{"vaults":[{{"items":[{i2},{i3}]}}]}}]}}"#
    );
    let r = pux1(&zip1(&doc));
    if titles(&r) != vec!["second", "third"] {
        bad.push(format!("repeated accounts: {:?}", titles(&r)));
    }
    let dup_title = item("001", "", "{}").replace(r#""title":"T""#, r#""title":"A","title":"B""#);
    let r = pux1(&pux(&[dup_title]));
    if titles(&r) != vec!["B"] {
        bad.push(format!("repeated overview title: {:?}", titles(&r)));
    }
    // first value entry in document order
    let uri = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ";
    let fields = vec![
        (
            "F1".to_string(),
            format!(r#"{{"string":"plain one","totp":{uri:?}}}"#),
        ),
        (
            "F2".to_string(),
            format!(r#"{{"totp":{uri:?},"string":"plain two"}}"#),
        ),
    ];
    match pux1(&pux(&[item("001", "", &section_fields(&fields))])) {
        Ok(v) => {
            let get_f = |n: &str| {
                v[0].fields.iter().find(|f| f.name == n).map(|f| {
                    (
                        f.kind,
                        secrecy::ExposeSecret::expose_secret(&f.value).clone(),
                    )
                })
            };
            match get_f("F1") {
                Some((FieldKind::Text, s)) if s == "plain one" => {}
                o => bad.push(format!("F1 (string first): {o:?}")),
            }
            match get_f("F2") {
                Some((FieldKind::Totp, s)) if s.contains("GEZDGNBV") => {}
                o => bad.push(format!("F2 (totp first): {o:?}")),
            }
        }
        Err(e) => bad.push(format!("value entries: {e:?}")),
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
