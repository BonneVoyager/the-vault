use vault_core::import::{CsvMapping, ImportError, import_csv};
use vault_core::{
    ExposeSecret, Field, FieldKind, Item, KdfParams, SecretString, UnlockedVault, Uuid, export_csv,
};

fn field(name: &str, kind: FieldKind, v: &str) -> Field {
    Field::new(name, kind, SecretString::new(v.to_owned()), 1)
}

fn login(title: &str, user: &str, pw: &str) -> Item {
    let mut i = Item::new(title, Uuid::nil(), 1);
    i.fields.push(field("username", FieldKind::Text, user));
    i.fields.push(field("password", FieldKind::Password, pw));
    i
}

fn get<'a>(i: &'a Item, n: &str) -> &'a str {
    i.field(n).map_or("", |f| f.value.expose_secret().as_str())
}

fn vault(items: Vec<Item>) -> UnlockedVault {
    let mut v = UnlockedVault::create(
        &SecretString::new("pw".into()),
        KdfParams::for_tests(),
        Uuid::nil(),
    );
    for i in items {
        v.insert(i, 1);
    }
    v
}

#[test]
fn export_then_import_round_trips() {
    let mut tricky = login("a, \"b\"", "us,er", "p\nw\"d");
    tricky
        .fields
        .push(field("notes", FieldKind::Notes, "line1\nline2, with comma"));
    tricky
        .fields
        .push(field("url", FieldKind::Url, "https://x.test"));
    tricky.fields.push(field(
        "totp",
        FieldKind::Totp,
        "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ",
    ));
    let v = vault(vec![
        tricky,
        login("plain", "u", "p"),
        Item::new("n", Uuid::nil(), 1),
    ]);

    let out = export_csv(&v);
    let dev = Uuid::new_v4();
    let imported = import_csv(&out.0, &CsvMapping::default(), dev, 99).unwrap();
    assert_eq!(imported.len(), 3);

    let mut orig: Vec<&Item> = v.items().collect();
    orig.sort_by(|a, b| a.title.cmp(&b.title));
    let mut got: Vec<&Item> = imported.iter().collect();
    got.sort_by(|a, b| a.title.cmp(&b.title));
    for (o, g) in orig.iter().zip(&got) {
        assert_eq!(o.title, g.title);
        assert_eq!(g.tags, ["login"], "CSV rows get the login template tag");
        assert_eq!(g.device_id, dev);
        assert_eq!(g.modified_at, 99);
        for n in ["username", "password", "url", "notes", "totp"] {
            assert_eq!(get(o, n), get(g, n), "{} / {n}", o.title);
        }
    }
    assert_ne!(imported[0].id, imported[1].id);
    // Empty cells produce no field.
    let note = got.iter().find(|i| i.title == "n").unwrap();
    assert!(note.fields.is_empty());
}

/// CSV injection: a non-secret cell that would be read as a formula by a spreadsheet is
/// exported with a leading `'`, and `import_csv` strips exactly that quote again, so values
/// round-trip. Password and TOTP cells are written and read verbatim (review L-17).
#[test]
fn formula_cells_are_neutralised_on_export_and_restored_on_import() {
    let mut evil = login("=HYPERLINK(\"http://evil.test\")", "+1 555 0100", "-secret");
    evil.fields.push(field("url", FieldKind::Url, "@host"));
    evil.fields
        .push(field("notes", FieldKind::Notes, "\tindented"));
    evil.fields.push(field("totp", FieldKind::Totp, "\rcr"));
    // Values that already start with quotes: only quotes + trigger is affected (one more
    // quote on export so one strip restores it); anything else is left alone.
    let quoted = login("'=already quoted", "'plain apostrophe", "'");
    let mut twice = Item::new("''=twice", Uuid::nil(), 1);
    twice.fields.push(field("notes", FieldKind::Notes, "''"));
    let v = vault(vec![evil, quoted, twice]);

    let out = export_csv(&v);
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(true)
        .from_reader(out.0.as_slice());
    let mut rows: Vec<Vec<String>> = rdr
        .records()
        .map(|r| r.unwrap().iter().map(str::to_owned).collect())
        .collect();
    rows.sort();
    assert_eq!(rows.len(), 3);
    for row in &rows {
        // Columns 2 (password) and 5 (totp) are secrets and never guarded.
        for (_, cell) in row.iter().enumerate().filter(|(i, _)| ![2, 5].contains(i)) {
            assert!(
                !cell.starts_with(['=', '+', '-', '@', '\t', '\r']),
                "cell {cell:?} would be read as a formula"
            );
        }
    }
    assert_eq!(
        rows[2],
        [
            "'=HYPERLINK(\"http://evil.test\")",
            "'+1 555 0100",
            "-secret",
            "'@host",
            "'\tindented",
            "\rcr"
        ]
    );
    assert_eq!(rows[0], ["'''=twice", "", "", "", "''", ""]);
    assert_eq!(
        rows[1],
        ["''=already quoted", "'plain apostrophe", "'", "", "", ""]
    );

    let imported = import_csv(&out.0, &CsvMapping::default(), Uuid::nil(), 1).unwrap();
    let mut got: Vec<&Item> = imported.iter().collect();
    got.sort_by(|a, b| a.title.cmp(&b.title));
    let mut orig: Vec<&Item> = v.items().collect();
    orig.sort_by(|a, b| a.title.cmp(&b.title));
    for (o, g) in orig.iter().zip(&got) {
        assert_eq!(o.title, g.title);
        for n in ["username", "password", "url", "notes", "totp"] {
            assert_eq!(get(o, n), get(g, n), "{} / {n}", o.title);
        }
    }

    // A foreign CSV that follows the same guidance: the quote is stripped only before a
    // trigger character, and never from a password.
    let foreign = b"title,username,password,url,notes,totp\n'=x,'y,'-z,,,\n'\t,'' ,''+,,,\n";
    let items = import_csv(foreign, &CsvMapping::default(), Uuid::nil(), 1).unwrap();
    assert_eq!(items[0].title, "=x");
    assert_eq!(get(&items[0], "username"), "'y");
    assert_eq!(get(&items[0], "password"), "'-z");
    assert_eq!(items[1].title, "\t");
    assert_eq!(get(&items[1], "username"), "'' ");
    assert_eq!(get(&items[1], "password"), "''+");
}

/// Review L-17: a password (or TOTP) starting with a formula trigger, or with a quote before
/// one, leaves the export unaltered and comes back identical through our own import.
#[test]
fn secret_starting_with_a_trigger_round_trips_unaltered() {
    let mut item = login("Site", "user", "=SUM(A1)");
    item.fields
        .push(field("totp", FieldKind::Totp, "-not-a-formula"));
    let quoted = login("Quoted", "user", "'=pw");
    let v = vault(vec![item, quoted]);
    let out = export_csv(&v);
    let text = std::str::from_utf8(&out.0).unwrap();
    assert!(
        text.contains(",=SUM(A1),") && !text.contains("'=SUM"),
        "{text}"
    );
    assert!(
        text.contains(",-not-a-formula") && text.contains(",'=pw,"),
        "{text}"
    );
    let back = import_csv(&out.0, &CsvMapping::default(), Uuid::nil(), 1).unwrap();
    let site = back.iter().find(|i| i.title == "Site").unwrap();
    assert_eq!(get(site, "password"), "=SUM(A1)");
    assert_eq!(get(site, "totp"), "-not-a-formula");
    let quoted = back.iter().find(|i| i.title == "Quoted").unwrap();
    assert_eq!(get(quoted, "password"), "'=pw");
}

/// Review L-17: the guard still applies to the non-secret columns.
#[test]
fn title_starting_with_a_trigger_is_still_guarded() {
    let v = vault(vec![login("=cmd|' /C calc'!A0", "@user", "pw")]);
    let out = export_csv(&v);
    let mut rdr = csv::Reader::from_reader(out.0.as_slice());
    let row = rdr.records().next().unwrap().unwrap();
    assert_eq!(&row[0], "'=cmd|' /C calc'!A0");
    assert_eq!(&row[1], "'@user");
    let back = import_csv(&out.0, &CsvMapping::default(), Uuid::nil(), 1).unwrap();
    assert_eq!(back[0].title, "=cmd|' /C calc'!A0");
    assert_eq!(get(&back[0], "username"), "@user");
}

/// Review L-16: more than 100 000 rows is refused while importing, with the bound named.
#[test]
fn csv_row_count_is_capped() {
    let mut csv = b"title,username,password,url,notes,totp\n".to_vec();
    csv.extend(b"a\n".repeat(100_001));
    let err = import_csv(&csv, &CsvMapping::default(), Uuid::nil(), 1).unwrap_err();
    assert!(
        matches!(&err, ImportError::TooLarge(m) if m == "import holds more than 100000 items"),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "import too large: import holds more than 100000 items"
    );
}

#[test]
fn imported_rows_are_created_now_and_section_headings_are_not_exported() {
    let items = import_csv(
        b"title,username,password,url,notes,totp\nA,u,p,,,\n",
        &CsvMapping::default(),
        Uuid::nil(),
        77,
    )
    .unwrap();
    assert_eq!(
        items[0].created_at,
        Some(77),
        "CSV has no creation time: now"
    );

    // A section heading is skipped by both lookups: by name (`notes`) and by kind.
    let mut i = Item::new("s", Uuid::nil(), 1);
    i.fields
        .push(field("notes", FieldKind::Section, "heading-value"));
    i.fields.push(field("Username", FieldKind::Section, ""));
    i.fields.push(field("login", FieldKind::Text, "alice"));
    let out = export_csv(&vault(vec![i]));
    let text = String::from_utf8(out.0.clone()).unwrap();
    assert!(
        text.contains("\ns,,,,,\n"),
        "section heading never fills a column: {text:?}"
    );
    assert!(!text.contains("heading-value"));
}

#[test]
fn export_has_no_category_gate_on_credentials() {
    // Item kinds are gone (2026-10-30): a "note" (by template tag) that carries a password
    // field exports it like any other item, and an item without one gets an empty cell.
    let mut n = Item::new("n", Uuid::nil(), 1);
    n.tags.push("note".into());
    n.fields
        .push(field("password", FieldKind::Password, "exported-pw"));
    n.fields.push(field("notes", FieldKind::Notes, "body"));
    let bare = Item::new("bare", Uuid::nil(), 1);
    let out = export_csv(&vault(vec![n, bare]));
    let text = String::from_utf8(out.0.clone()).unwrap();
    assert!(text.starts_with("title,username,password,url,notes,totp"));
    assert!(text.contains("n,,exported-pw,,body,"));
    assert!(text.contains("bare,,,,,"));
}

#[test]
fn missing_column() {
    let csv = b"title,username\na,b\n";
    match import_csv(csv, &CsvMapping::default(), Uuid::nil(), 1) {
        Err(ImportError::MissingColumn(c)) => assert_eq!(c, "password"),
        other => panic!("unexpected: {:?}", other.map(|v| v.len())),
    }
}

#[test]
fn custom_mapping_and_headerless() {
    let m = CsvMapping {
        title: "name".into(),
        username: "login".into(),
        password: "pass".into(),
        url: String::new(),
        notes: String::new(),
        totp: None,
        has_header: true,
    };
    let items = import_csv(b"Name,Login,Pass\nx,u,p\n", &m, Uuid::nil(), 1).unwrap();
    assert_eq!(get(&items[0], "username"), "u");

    let m = CsvMapping {
        title: "0".into(),
        username: "1".into(),
        password: "2".into(),
        url: String::new(),
        notes: String::new(),
        totp: None,
        has_header: false,
    };
    let items = import_csv(b"x,u,p\n", &m, Uuid::nil(), 1).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "x");
    assert_eq!(get(&items[0], "password"), "p");
}

#[test]
fn export_matches_field_names_case_insensitively() {
    let mut i = Item::new("T", Uuid::nil(), 1);
    i.fields.push(field("Username", FieldKind::Text, "alice"));
    i.fields.push(field("Password", FieldKind::Password, "pw1"));
    let out = export_csv(&vault(vec![i]));
    let text = String::from_utf8(out.0.clone()).unwrap();
    assert!(text.contains("T,alice,pw1,,,"), "{text}");
}

/// Security review 2026-11-28: the byte budget also charges a fixed cost per item, field and
/// tag; the largest accepted import is still 100 000 minimal rows (a title only), and one more is refused. A row with two fields costs
/// about 1 KB charged, so such a file stops near 63 000 rows.
#[test]
fn a_hundred_thousand_minimal_rows_are_accepted_and_one_more_is_not() {
    let build = |rows: usize| {
        format!(
            "title,username,password,url,notes,totp\n{}",
            "a,,,,,\n".repeat(rows)
        )
    };
    let items = import_csv(
        build(100_000).as_bytes(),
        &CsvMapping::default(),
        Uuid::nil(),
        1,
    )
    .unwrap();
    assert_eq!(items.len(), 100_000);
    assert!(matches!(
        import_csv(build(100_001).as_bytes(), &CsvMapping::default(), Uuid::nil(), 1),
        Err(ImportError::TooLarge(m)) if m == "import holds more than 100000 items"
    ));
}

#[test]
fn an_otpauth_cell_in_a_text_column_is_masked() {
    let csv =
        "title,username,password,url,notes,totp\nt,OtpAuth://totp/x?secret=ABC,,,,\nu,plain,,,,\n";
    let items = import_csv(csv.as_bytes(), &CsvMapping::default(), Uuid::nil(), 1).unwrap();
    assert_eq!(
        items[0].field("username").unwrap().kind,
        FieldKind::Password
    );
    assert_eq!(items[1].field("username").unwrap().kind, FieldKind::Text);
}

#[test]
fn csv_field_overhead_counts() {
    // 70 000 rows of title + username + password: the text is under 1 MiB, the charged element
    // cost is about 75 MiB.
    let csv = format!(
        "title,username,password,url,notes,totp\n{}",
        "a,b,c,,,\n".repeat(70_000)
    );
    assert!(matches!(
        import_csv(csv.as_bytes(), &CsvMapping::default(), Uuid::nil(), 1),
        Err(ImportError::TooLarge(m)) if m.starts_with("the import is over its size budget of 64 MiB")
    ));
}

/// Security review 2026-11-28 (re-review): a record is bounded to 1 000 columns on the raw
/// bytes, before the reader builds it; the header row too.
#[test]
fn csv_column_cap() {
    let wide = |n: usize| ",".repeat(n - 1);
    let too_wide = |csv: &str| {
        matches!(
            import_csv(csv.as_bytes(), &CsvMapping::default(), Uuid::nil(), 1),
            Err(ImportError::TooLarge(m)) if m == "a CSV row has more than 1000 columns"
        )
    };
    let head = "title,username,password,url,notes,totp";
    // exactly 1 000 columns is fine, 1 001 is not; in a row, in the header, with CRLF.
    assert!(
        import_csv(
            format!("{head}\r\nt{}\r\n", wide(1_000)).as_bytes(),
            &CsvMapping::default(),
            Uuid::nil(),
            1
        )
        .is_ok()
    );
    assert!(too_wide(&format!("{head}\nt{}\n", wide(1_001))));
    assert!(too_wide(&format!("{head}\r\nt{}\r\n", wide(1_001))));
    assert!(too_wide(&format!("{head}{}\nt\n", wide(1_001))));
    // 3 million commas (the reviewer ran 60 million): refused without building the record.
    assert!(too_wide(&format!("{head}\nt{}\n", wide(3_000_000))));
    // Quoted commas are not columns.
    let quoted = format!("{head}\n\"{}\",u\n", ",".repeat(5_000));
    assert!(import_csv(quoted.as_bytes(), &CsvMapping::default(), Uuid::nil(), 1).is_ok());
    // A quote inside an unquoted field does not open a quoted one, as in the reader.
    assert!(too_wide(&format!("{head}\nab\"c{}\n", wide(1_001))));
}

#[test]
fn text_limit_message_names_what_was_exceeded() {
    let csv = format!(
        "title,username,password,url,notes,totp\n{}",
        "a,b,c,,,\n".repeat(70_000)
    );
    match import_csv(csv.as_bytes(), &CsvMapping::default(), Uuid::nil(), 1) {
        Err(ImportError::TooLarge(m)) => {
            assert!(m.contains("size budget of 64 MiB"), "{m}");
            assert!(m.contains("items"), "{m}");
        }
        other => panic!("{:?}", other.map(|v| v.len())),
    }
}

#[test]
fn an_otpauth_cell_in_a_url_column_is_masked_but_notes_are_not() {
    let csv =
        "title,username,password,url,notes,totp\nt,,,otpauth://totp/x?secret=A,otpauth://totp/y,\n";
    let items = import_csv(csv.as_bytes(), &CsvMapping::default(), Uuid::nil(), 1).unwrap();
    assert_eq!(items[0].field("url").unwrap().kind, FieldKind::Password);
    assert_eq!(items[0].field("notes").unwrap().kind, FieldKind::Notes);
}

/// Bug hunt 2026-11-30: the column cap is exact in the header row too.
#[test]
fn csv_column_cap_is_exact_in_the_header_row() {
    let head = "title,username,password,url,notes,totp";
    let extra = |n: usize| ",x".repeat(n - 6);
    let ok = format!("{head}{}\nt\n", extra(1_000));
    assert!(import_csv(ok.as_bytes(), &CsvMapping::default(), Uuid::nil(), 1).is_ok());
    let over = format!("{head}{}\nt\n", extra(1_001));
    assert!(matches!(
        import_csv(over.as_bytes(), &CsvMapping::default(), Uuid::nil(), 1),
        Err(ImportError::TooLarge(m)) if m == "a CSV row has more than 1000 columns"
    ));
}

/// Security scan 2026-12-05 finding 34: a sensitive field never lands in a visible column.
#[test]
fn sensitive_fields_never_fill_the_visible_columns() {
    let mut i = Item::new("t", Uuid::nil(), 1);
    i.fields
        .push(field("username", FieldKind::Password, "SECRET-U"));
    i.fields.push(field("notes", FieldKind::Pin, "SECRET-N"));
    i.fields.push(field("URL", FieldKind::Password, "SECRET-L"));
    let v = vault(vec![i]);
    let out = export_csv(&v);
    let mut rdr = csv::Reader::from_reader(out.0.as_slice());
    let rec = rdr.records().next().unwrap().unwrap();
    // title,username,password,url,notes,totp
    assert_eq!((&rec[1], &rec[3], &rec[4]), ("", "", ""));
    // Observation: the password column takes the first Password-kind field even when it is
    // named `username` (the secret column, unchanged).
    assert_eq!(&rec[2], "SECRET-U");
    for (idx, cell) in rec.iter().enumerate() {
        if idx != 2 && idx != 5 {
            assert!(!cell.contains("SECRET-"), "column {idx}: {cell}");
        }
    }
    let imported = import_csv(&out.0, &CsvMapping::default(), Uuid::nil(), 9).unwrap();
    for f in &imported[0].fields {
        let secret = ["SECRET-U", "SECRET-N", "SECRET-L"]
            .iter()
            .any(|s| f.value.expose_secret() == s);
        assert!(!secret || f.kind.is_sensitive(), "{}: {:?}", f.name, f.kind);
    }
}

#[test]
fn a_later_text_field_is_exported_instead_of_a_sensitive_one() {
    let mut i = Item::new("t", Uuid::nil(), 1);
    i.fields
        .push(field("username", FieldKind::Password, "SECRET"));
    i.fields.push(field("Username", FieldKind::Text, "alice"));
    let out = export_csv(&vault(vec![i]));
    let mut rdr = csv::Reader::from_reader(out.0.as_slice());
    let rec = rdr.records().next().unwrap().unwrap();
    assert_eq!(&rec[1], "alice");
}

fn only_record(v: &UnlockedVault) -> csv::StringRecord {
    let out = export_csv(v);
    let mut rdr = csv::Reader::from_reader(out.0.as_slice());
    rdr.records().next().unwrap().unwrap()
}

/// A one-time-code field or one of a kind this build does not know, named `notes` or `url`,
/// is not exported in the visible notes or url column (02 `export_csv`).
#[test]
fn totp_and_unknown_kind_fields_named_notes_or_url_are_not_in_visible_columns() {
    let mut other = field("notes", FieldKind::Other, "SECRET-UNKNOWN");
    other.kind_raw = Some("number".to_owned());
    let mut i = Item::new("t", Uuid::nil(), 1);
    i.fields
        .push(field("notes", FieldKind::Totp, "SECRET-TOTP-N"));
    i.fields
        .push(field("url", FieldKind::Totp, "SECRET-TOTP-U"));
    i.fields.push(other);
    let mut j = Item::new("u", Uuid::nil(), 1);
    let mut other_url = field("url", FieldKind::Other, "SECRET-UNKNOWN-U");
    other_url.kind_raw = Some("number".to_owned());
    j.fields.push(other_url);
    for item in [i, j] {
        let rec = only_record(&vault(vec![item]));
        // title,username,password,url,notes,totp
        assert_eq!((&rec[1], &rec[3], &rec[4]), ("", "", ""), "{rec:?}");
        for (idx, cell) in rec.iter().enumerate() {
            if idx != 2 && idx != 5 {
                assert!(!cell.contains("SECRET-"), "column {idx}: {cell}");
            }
        }
        assert!(!rec[2].contains("SECRET-UNKNOWN"), "{rec:?}");
    }
}

/// 02 "Stated consequence": a Text field named `password` takes the password column, and a
/// password-kind field named `username` then has no column at all; the masked secret is
/// lost from the file silently (documented).
#[test]
fn a_masked_field_named_username_beside_a_text_password_is_in_no_column() {
    let mut i = Item::new("t", Uuid::nil(), 1);
    i.fields.push(field("password", FieldKind::Text, "TEXT-PW"));
    i.fields
        .push(field("username", FieldKind::Password, "MASKED-SECRET"));
    let rec = only_record(&vault(vec![i]));
    assert_eq!(&rec[2], "TEXT-PW", "{rec:?}");
    assert_eq!(&rec[1], "", "{rec:?}");
    assert!(
        rec.iter().all(|c| !c.contains("MASKED-SECRET")),
        "the masked secret is in a column: {rec:?}"
    );
}
