//! 1PUX import (`import_1pux`).

mod common;

use std::io::Write;

use serde_json::{Value, json};
use vault_core::import::{ImportError, import_1pux};
use vault_core::{ExposeSecret, FieldKind, Item, Uuid};

const NOW: u64 = 1_700_000_000_000;

fn zip_with(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    for (name, data) in files {
        w.start_file(*name, opts).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn archive(data: &Value) -> Vec<u8> {
    zip_with(&[
        ("export.attributes", b"{}"),
        ("export.data", data.to_string().as_bytes()),
    ])
}

fn export(items: Vec<Value>) -> Value {
    json!({"accounts": [{"vaults": [{"attrs": {}, "items": items}]}]})
}

fn val(item: &Item, name: &str) -> String {
    item.field(name)
        .unwrap_or_else(|| panic!("missing field {name}"))
        .value
        .expose_secret()
        .clone()
}

fn sample() -> Value {
    let history: Vec<Value> = (1..=12)
        .map(|i| json!({"value": format!("old{i}"), "time": 1000 + i}))
        .collect();
    export(vec![
        json!({
            "uuid": "a", "favIndex": 1, "createdAt": 1, "updatedAt": 2, "state": "active",
            "categoryUuid": "001",
            "details": {
                "loginFields": [
                    {"value": "alice", "name": "u", "fieldType": "T", "designation": "username"},
                    {"value": "s3cret", "name": "p", "fieldType": "P", "designation": "password"}
                ],
                "notesPlain": "some notes",
                "sections": [{"title": "Extra", "fields": [
                    {"title": "one-time", "id": "t", "value": {"totp": "otpauth://totp/x?secret=ABC"}},
                    {"title": "username", "id": "u2", "value": {"string": "dup"}},
                    {"title": "username", "id": "u3", "value": {"string": "dup2"}},
                    {"title": "since", "id": "d", "value": {"date": 1_700_000_000}},
                    {"title": "", "id": "fallback-id", "value": {"email": "a@b.c"}}
                ]}],
                "passwordHistory": history
            },
            "overview": {"title": "Example", "url": "https://example.com", "tags": ["work", "dev"],
                         "urls": [{"url": "https://example.com"}]}
        }),
        json!({"uuid": "b", "favIndex": 0, "state": "active", "categoryUuid": "003",
               "details": {"notesPlain": "note body"}, "overview": {"title": "My note"}}),
        json!({"uuid": "c", "state": "active", "categoryUuid": "002",
               "details": {"sections": [{"title": "", "fields": [
                   {"title": "number", "id": "ccnum", "value": {"creditCardNumber": "4111111111111111"}},
                   {"title": "expiry date", "id": "expiry", "value": {"monthYear": 202912}},
                   {"title": "verification number", "id": "cvv", "value": {"concealed": "123"}}
               ]}]},
               "overview": {"title": "Visa"}}),
        json!({"uuid": "d", "state": "active", "categoryUuid": "004",
               "details": {"sections": [{"title": "Name", "fields": [
                   {"title": "first name", "id": "fn", "value": {"string": "Alice"}}]}]},
               "overview": {"title": ""}}),
        json!({"uuid": "e", "state": "archived", "categoryUuid": "001",
               "details": {}, "overview": {"title": "Old"}}),
    ])
}

#[test]
fn imports_active_items() {
    let dev = Uuid::new_v4();
    let items = import_1pux(&archive(&sample()), dev, NOW).unwrap();
    assert_eq!(items.len(), 4);
    for it in &items {
        assert_eq!(it.modified_at, NOW);
        assert_eq!(it.device_id, dev);
        assert!(it.fields.iter().all(|f| f.modified_at == NOW));
    }
    let ids: std::collections::HashSet<_> = items.iter().map(|i| i.id).collect();
    assert_eq!(ids.len(), 4);
    // Categories map to template tags (item kinds were removed on 2026-10-30).
    assert_eq!(
        items.iter().map(|i| i.tags[0].as_str()).collect::<Vec<_>>(),
        ["login", "note", "card", "identity"]
    );
    assert!(items.iter().all(|i| i.title != "Old"));
    assert_eq!(items[3].title, "Untitled");
    // `createdAt` (seconds) becomes `created_at` (millis); an item without one gets `now`.
    assert_eq!(
        items.iter().map(|i| i.created_at).collect::<Vec<_>>(),
        [Some(1_000), Some(NOW), Some(NOW), Some(NOW)],
        "a carries createdAt: 1; b, c and d have none"
    );
}

#[test]
fn created_at_ignores_unusable_values() {
    let items = import_1pux(
        &archive(&export(vec![
            json!({"uuid": "z", "state": "active", "categoryUuid": "001", "createdAt": 0,
                   "details": {}, "overview": {"title": "Zero"}}),
            json!({"uuid": "s", "state": "active", "categoryUuid": "001", "createdAt": "1700000000",
                   "details": {}, "overview": {"title": "String"}}),
            json!({"uuid": "n", "state": "active", "categoryUuid": "001", "createdAt": -5,
                   "details": {}, "overview": {"title": "Negative"}}),
            json!({"uuid": "r", "state": "active", "categoryUuid": "001", "createdAt": 1_700_000_000,
                   "details": {}, "overview": {"title": "Real"}}),
        ])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    assert_eq!(
        items.iter().map(|i| i.created_at).collect::<Vec<_>>(),
        [Some(NOW), Some(NOW), Some(NOW), Some(1_700_000_000_000)],
        "zero, text and negative fall back to now; a real stamp is kept"
    );
}

#[test]
fn login_fields_tags_favorite_history() {
    let items = import_1pux(&archive(&sample()), Uuid::nil(), NOW).unwrap();
    let login = &items[0];
    assert_eq!(login.title, "Example");
    assert!(login.favorite);
    assert_eq!(login.tags, ["login", "work", "dev"]);
    assert_eq!(val(login, "username"), "alice");
    assert_eq!(login.field("username").unwrap().kind, FieldKind::Text);
    assert_eq!(val(login, "password"), "s3cret");
    assert_eq!(login.field("password").unwrap().kind, FieldKind::Password);
    assert_eq!(val(login, "url"), "https://example.com");
    assert_eq!(login.field("url").unwrap().kind, FieldKind::Url);
    assert_eq!(val(login, "notes"), "some notes");
    assert_eq!(login.field("notes").unwrap().kind, FieldKind::Notes);

    let totp = login.field("one-time").unwrap();
    assert_eq!(totp.kind, FieldKind::Totp);
    assert_eq!(totp.value.expose_secret(), "otpauth://totp/x?secret=ABC");
    assert_eq!(totp.section.as_deref(), Some("Extra"));
    assert_eq!(login.field("password").unwrap().section, None);

    // Name collisions get a suffix.
    assert_eq!(val(login, "username (2)"), "dup");
    assert_eq!(val(login, "username (3)"), "dup2");
    // Title empty falls back to id.
    assert_eq!(login.field("fallback-id").unwrap().kind, FieldKind::Email);
    // Dates.
    assert_eq!(val(login, "since"), "2023-11-14");
    assert_eq!(login.field("since").unwrap().kind, FieldKind::Date);

    // History: 12 entries capped to the 10 newest.
    assert_eq!(login.history.len(), 10);
    assert_eq!(login.history[0].value.expose_secret(), "old12");
    assert_eq!(login.history[0].replaced_at, 1012 * 1000);
    assert_eq!(login.history[9].value.expose_secret(), "old3");
    let mut names: Vec<_> = login.fields.iter().map(|f| f.name.clone()).collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), login.fields.len());
}

#[test]
fn card_note_identity() {
    let items = import_1pux(&archive(&sample()), Uuid::nil(), NOW).unwrap();
    assert_eq!(val(&items[1], "notes"), "note body");
    assert!(!items[1].favorite);
    let card = &items[2];
    assert_eq!(val(card, "number"), "4111111111111111");
    assert_eq!(card.field("number").unwrap().kind, FieldKind::Text);
    let exp = card.field("expiry date").unwrap();
    assert_eq!(exp.kind, FieldKind::MonthYear);
    assert_eq!(exp.value.expose_secret(), "12/2029");
    let cvv = card.field("verification number").unwrap();
    assert_eq!(cvv.kind, FieldKind::Password);
    assert_eq!(cvv.value.expose_secret(), "123");
    let id = &items[3];
    assert_eq!(val(id, "first name"), "Alice");
    assert_eq!(
        id.field("first name").unwrap().section.as_deref(),
        Some("Name")
    );
}

#[test]
fn template_tag_dedups_case_insensitively_with_source_tags() {
    // The source already tags the item "Login" / "CARD": keep its spelling and position, do
    // not add a second copy. Items without such a tag get the lowercase template tag first.
    let data = export(vec![
        json!({"state": "active", "categoryUuid": "001",
               "details": {}, "overview": {"title": "A", "tags": ["work", "Login"]}}),
        json!({"state": "active", "categoryUuid": "002",
               "details": {}, "overview": {"title": "B", "tags": ["CARD"]}}),
        json!({"state": "active", "categoryUuid": "004",
               "details": {}, "overview": {"title": "C", "tags": ["x"]}}),
    ]);
    let items = import_1pux(&archive(&data), Uuid::nil(), NOW).unwrap();
    assert_eq!(items[0].tags, ["work", "Login"]);
    assert_eq!(items[1].tags, ["CARD"]);
    assert_eq!(items[2].tags, ["identity", "x"]);
}

#[test]
fn malformed_inputs() {
    let bad_json = zip_with(&[("export.data", b"{ not json")]);
    assert!(matches!(
        import_1pux(&bad_json, Uuid::nil(), NOW),
        Err(ImportError::Malformed(_))
    ));
    let no_data = zip_with(&[("export.attributes", b"{}")]);
    assert!(matches!(
        import_1pux(&no_data, Uuid::nil(), NOW),
        Err(ImportError::Malformed(_))
    ));
    assert!(matches!(
        import_1pux(b"not a zip", Uuid::nil(), NOW),
        Err(ImportError::Malformed(_))
    ));
}

#[test]
fn malformed_error_does_not_leak_values() {
    let bad = zip_with(&[("export.data", br#"{"password": "hunter2" oops"#)]);
    let err = import_1pux(&bad, Uuid::nil(), NOW).err().unwrap();
    assert!(!err.to_string().contains("hunter2"));
}

#[test]
fn zero_items_is_ok() {
    assert!(
        import_1pux(&archive(&export(vec![])), Uuid::nil(), NOW)
            .unwrap()
            .is_empty()
    );
    assert!(
        import_1pux(&archive(&json!({})), Uuid::nil(), NOW)
            .unwrap()
            .is_empty()
    );
}

/// Offset of the central-directory header (`PK\x01\x02`) for `name`.
fn central_dir_entry(zip: &[u8], name: &str) -> usize {
    (0..zip.len().saturating_sub(46))
        .find(|&i| {
            zip[i..i + 4] == [0x50, 0x4b, 0x01, 0x02] && {
                let n = usize::from(u16::from_le_bytes([zip[i + 28], zip[i + 29]]));
                zip.get(i + 46..i + 46 + n) == Some(name.as_bytes())
            }
        })
        .expect("central directory entry")
}

/// The same archive with `name`'s *declared* uncompressed size (central directory offset 24)
/// replaced; the entry's bytes are untouched.
fn with_declared_size(mut zip: Vec<u8>, name: &str, size: u32) -> Vec<u8> {
    let at = central_dir_entry(&zip, name) + 24;
    zip[at..at + 4].copy_from_slice(&size.to_le_bytes());
    zip
}

#[test]
fn oversized_export_data_is_too_large() {
    // Valid JSON padded with whitespace past the 16 MiB cap. The zip writer records the true
    // size, so this is refused from the central directory, before inflation.
    let mut big = br#"{"accounts":[]}"#.to_vec();
    big.resize(16 * 1024 * 1024 + 16, b' ');
    let z = zip_with(&[("export.data", &big)]);
    assert!(matches!(
        import_1pux(&z, Uuid::nil(), NOW),
        Err(ImportError::TooLarge(m)) if m.contains("larger than 16 MiB")
    ));
    // A declared size that lies small is refused too. Since zip 9 the reader itself stops one
    // byte past the declared size and fails the read, so this surfaces as `Malformed` before
    // the importer's own `take(16 MiB + 1)` backstop is reached (with zip 2.6.1 it was the
    // backstop's `TooLarge`). Either way nothing past the cap is inflated.
    let lying = with_declared_size(z, "export.data", 16);
    assert!(matches!(
        import_1pux(&lying, Uuid::nil(), NOW),
        Err(ImportError::Malformed(m)) if m == "cannot read export.data"
    ));
}

/// Bug hunt 2026-11-06 M2: the bound is on `export.data` as the central directory declares
/// it, checked before any byte of the entry is inflated, and it is the only bound: the archive
/// itself may be larger (1PUX exports carry document attachments under `files/`).
#[test]
fn declared_oversize_export_data_is_refused_before_inflation() {
    let data = export(vec![]).to_string();
    let scan = vec![0u8; 3 * 1024 * 1024];
    let z = zip_with(&[
        ("export.attributes", b"{}"),
        ("export.data", data.as_bytes()),
        ("files/scan.pdf", &scan),
    ]);
    assert!(
        z.len() > data.len(),
        "the sibling entry makes the archive bigger than the JSON"
    );
    assert!(
        import_1pux(&z, Uuid::nil(), NOW).unwrap().is_empty(),
        "a normal export with a large sibling entry imports"
    );
    // The entry's bytes are valid, so had the importer inflated them the import would have
    // succeeded; the typed error proves the declared size was checked first.
    let forged = with_declared_size(z, "export.data", 16 * 1024 * 1024 + 1);
    match import_1pux(&forged, Uuid::nil(), NOW) {
        Err(ImportError::TooLarge(m)) => assert!(m.contains("larger than 16 MiB"), "{m}"),
        other => panic!("expected TooLarge, got {:?}", other.map(|v| v.len())),
    }
    // Exactly at the cap is still accepted (the check is `>`).
    let at_cap = with_declared_size(
        zip_with(&[("export.data", data.as_bytes())]),
        "export.data",
        16 * 1024 * 1024,
    );
    assert!(import_1pux(&at_cap, Uuid::nil(), NOW).is_ok());
}

#[test]
fn odd_month_year_kept_raw_and_empty_section_is_none() {
    let data = export(vec![json!({"state": "active", "categoryUuid": "002",
        "details": {"sections": [{"title": "", "fields": [
            {"title": "exp", "value": {"monthYear": 20291}}]}]},
        "overview": {"title": "C"}})]);
    let items = import_1pux(&archive(&data), Uuid::nil(), NOW).unwrap();
    let f = items[0].field("exp").unwrap();
    assert_eq!(f.value.expose_secret(), "20291");
    assert_eq!(f.section, None);
}

#[test]
fn duplicate_field_names_are_deduplicated_in_linear_time() {
    let fields: Vec<Value> = (0..5000)
        .map(|i| json!({"title": "dup", "id": format!("i{i}"), "value": {"string": format!("v{i}")}}))
        .collect();
    let data = export(vec![json!({
        "uuid": "a", "createdAt": 1, "updatedAt": 2, "state": "active", "categoryUuid": "001",
        "overview": {"title": "Many"},
        "details": {"sections": [{"title": "S", "fields": fields}]}
    })]);
    let bytes = archive(&data);
    let start = std::time::Instant::now();
    let items = import_1pux(&bytes, Uuid::nil(), NOW).unwrap();
    assert!(start.elapsed() < std::time::Duration::from_secs(1));
    let item = &items[0];
    assert_eq!(item.fields.len(), 5000);
    let names: Vec<&str> = item.fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(&names[..4], ["dup", "dup (2)", "dup (3)", "dup (4)"]);
    assert_eq!(names[4999], "dup (5000)");
    let unique: std::collections::HashSet<_> = names.iter().collect();
    assert_eq!(unique.len(), 5000);
}

#[test]
fn literal_suffixed_name_does_not_collide_with_generated_suffix() {
    let f =
        |id: &str, title: &str, v: &str| json!({"title": title, "id": id, "value": {"string": v}});
    let data = export(vec![json!({
        "uuid": "a", "createdAt": 1, "updatedAt": 2, "state": "active", "categoryUuid": "001",
        "overview": {"title": "T"},
        "details": {"sections": [{"title": "S", "fields": [
            f("1", "x (2)", "literal"), f("2", "x", "first"), f("3", "x", "second"), f("4", "x", "third"),
        ]}]}
    })]);
    let items = import_1pux(&archive(&data), Uuid::nil(), NOW).unwrap();
    let names: Vec<&str> = items[0].fields.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names, ["x (2)", "x", "x (3)", "x (4)"]);
    assert_eq!(val(&items[0], "x (2)"), "literal");
}

/// Offset of the End of Central Directory record (`PK\x05\x06`), searched from the end.
fn eocd(zip: &[u8]) -> usize {
    (0..=zip.len() - 22)
        .rev()
        .find(|&i| zip[i..i + 4] == [0x50, 0x4b, 0x05, 0x06])
        .expect("EOCD")
}

/// The same archive with both EOCD entry counts ("on this disk" at +8, total at +10)
/// replaced; the central directory itself is untouched.
fn with_declared_entries(mut zip: Vec<u8>, count: u16) -> Vec<u8> {
    let at = eocd(&zip);
    zip[at + 8..at + 10].copy_from_slice(&count.to_le_bytes());
    zip[at + 10..at + 12].copy_from_slice(&count.to_le_bytes());
    zip
}

/// Security review 2026-11-06: the entry count is bounded from the EOCD record before the zip
/// reader builds its directory. The archive holds one real entry, so a declared count past
/// the cap is refused with the typed error before any entry is read (had the reader run, it
/// would have failed on the missing second entry with `Malformed` instead).
#[test]
fn declared_entry_count_over_the_cap_is_refused_before_any_entry_is_read() {
    let data = export(vec![]).to_string();
    let z = zip_with(&[("export.data", data.as_bytes())]);
    assert!(import_1pux(&z, Uuid::nil(), NOW).unwrap().is_empty());

    let over = with_declared_entries(z.clone(), 10_001);
    match import_1pux(&over, Uuid::nil(), NOW) {
        Err(ImportError::TooLarge(m)) => assert!(m.contains("more than 10000 entries"), "{m}"),
        other => panic!("expected TooLarge, got {:?}", other.map(|v| v.len())),
    }
    // Exactly the cap passes the count check; the zip reader then trips on the lie.
    let at_cap = with_declared_entries(z.clone(), 10_000);
    assert!(matches!(
        import_1pux(&at_cap, Uuid::nil(), NOW),
        Err(ImportError::Malformed(_))
    ));
    // Only the "on this disk" count forged (the field zip 9.6 actually reads).
    let mut disk_only = z.clone();
    let at = eocd(&disk_only);
    disk_only[at + 8..at + 10].copy_from_slice(&60_000u16.to_le_bytes());
    assert!(matches!(
        import_1pux(&disk_only, Uuid::nil(), NOW),
        Err(ImportError::TooLarge(_))
    ));
    // ZIP64 markers are refused rather than resolved.
    let zip64 = with_declared_entries(z.clone(), u16::MAX);
    assert!(matches!(
        import_1pux(&zip64, Uuid::nil(), NOW),
        Err(ImportError::TooLarge(m)) if m.contains("ZIP64")
    ));
    let mut offset64 = z.clone();
    let at = eocd(&offset64);
    offset64[at + 16..at + 20].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        import_1pux(&offset64, Uuid::nil(), NOW),
        Err(ImportError::TooLarge(m)) if m.contains("ZIP64")
    ));
    // Only the directory size forged (small count, real offset): zip 9.6's `may_be_zip64`
    // also fires on this and would take the entry count from an appended ZIP64 record.
    let mut size64 = z.clone();
    let at = eocd(&size64);
    size64[at + 12..at + 16].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(matches!(
        import_1pux(&size64, Uuid::nil(), NOW),
        Err(ImportError::TooLarge(m)) if m.contains("ZIP64")
    ));
    // Errors never echo archive bytes.
    let err = import_1pux(&over, Uuid::nil(), NOW)
        .unwrap_err()
        .to_string();
    assert!(!err.contains("export"));

    // A fake small-count EOCD appended behind the real one does not hide the real count:
    // every plausible record in the trailing window is checked.
    let mut hidden = over.clone();
    let mut fake = vec![0x50, 0x4b, 0x05, 0x06];
    fake.extend_from_slice(&[0; 18]);
    hidden.extend_from_slice(&fake);
    assert!(matches!(
        import_1pux(&hidden, Uuid::nil(), NOW),
        Err(ImportError::TooLarge(_))
    ));

    // An archive comment is handled (the record is found behind it), and a normal export
    // with several entries still imports.
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    w.set_comment("exported by a tool").unwrap();
    for (name, body) in [
        ("export.attributes", b"{}".as_slice()),
        ("export.data", data.as_bytes()),
        ("files/a.pdf", &[0u8; 100]),
    ] {
        w.start_file(name, opts).unwrap();
        w.write_all(body).unwrap();
    }
    let commented = w.finish().unwrap().into_inner();
    assert!(
        import_1pux(&commented, Uuid::nil(), NOW)
            .unwrap()
            .is_empty()
    );
    // The window matches zip 9.6's own search (22 + 4 + 65536 bytes from the end): a record
    // 65560 bytes from the end, which zip would still consider, is checked too.
    let mut far = vec![0x50, 0x4b, 0x05, 0x06];
    far.extend_from_slice(&[0; 18]);
    far[8..10].copy_from_slice(&60_000u16.to_le_bytes());
    far[10..12].copy_from_slice(&60_000u16.to_le_bytes());
    far.extend_from_slice(&[0; 65_538]);
    assert!(matches!(
        import_1pux(&far, Uuid::nil(), NOW),
        Err(ImportError::TooLarge(_))
    ));

    // Too short to hold a record at all.
    assert!(matches!(
        import_1pux(b"PK\x05\x06", Uuid::nil(), NOW),
        Err(ImportError::Malformed(_))
    ));
}

/// Security review 2026-11-26 L-14. zip 9.6.1 searches 65 572 bytes back from the end for
/// the End of Central Directory signature (its in-memory record struct is 32 bytes, not the
/// 22-byte on-disk record); the 2026-11-06 guard searched 65 562. A real record placed in
/// that 10-byte gap, with a decoy record inside its own comment, passed the guard (which
/// saw only the decoy's small count) while zip, failing to read a directory from the decoy,
/// fell back to the real record and opened an archive over the entry cap. The guard now
/// scans past zip's window and the count zip resolved is checked again after opening.
#[test]
fn eocd_hidden_in_the_gap_behind_a_decoy_comment_is_still_counted() {
    const SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
    // A genuine archive with one entry over the cap. `files/` entries are never opened by
    // the importer, so if the archive is accepted the import succeeds with no items.
    let data = export(vec![]).to_string();
    let opts =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    w.start_file("export.data", opts).unwrap();
    w.write_all(data.as_bytes()).unwrap();
    for i in 0..10_000 {
        w.start_file(format!("files/{i}"), opts).unwrap();
    }
    // The real record must sit 65 570 bytes from the end: inside zip's window, outside the
    // old guard's. A comment is at most 65 535 bytes (22 + 65 535 = 65 557, inside the old
    // window), so the remaining 13 bytes are unclaimed junk after the comment; zip finds
    // records by signature and tolerates that.
    const REAL_FROM_END: usize = 65_570;
    const JUNK: usize = REAL_FROM_END - 22 - u16::MAX as usize;
    let comment_len = usize::from(u16::MAX);
    let mut comment = vec![0u8; comment_len];
    // The decoy, 100 bytes from the end of the file: declares one entry, an empty directory
    // at offset 0 and a 78-byte comment, so it ends exactly at the end of the file and the
    // guard treats it as a plausible record.
    let decoy_at = comment_len + JUNK - 100;
    comment[decoy_at..decoy_at + 4].copy_from_slice(&SIG);
    comment[decoy_at + 8..decoy_at + 10].copy_from_slice(&1u16.to_le_bytes());
    comment[decoy_at + 10..decoy_at + 12].copy_from_slice(&1u16.to_le_bytes());
    comment[decoy_at + 20..decoy_at + 22].copy_from_slice(&78u16.to_le_bytes());
    w.set_raw_comment(comment.into_boxed_slice()).unwrap();
    let mut z = w.finish().unwrap().into_inner();
    z.extend_from_slice(&[0u8; JUNK]);

    // Sanity: the real record is where the attack needs it and declares 10 001 entries.
    let real = z.len() - REAL_FROM_END;
    assert_eq!(z[real..real + 4], SIG);
    assert_eq!(
        u16::from_le_bytes([z[real + 10], z[real + 11]]),
        10_001,
        "real entry count"
    );
    assert_eq!(z[z.len() - 100..z.len() - 96], SIG, "decoy in the comment");

    match import_1pux(&z, Uuid::nil(), NOW) {
        Err(ImportError::TooLarge(m)) => assert!(m.contains("more than 10000 entries"), "{m}"),
        Err(other) => panic!("expected TooLarge, got {other:?}"),
        Ok(items) => panic!("archive over the cap was accepted ({} items)", items.len()),
    }

    // A bare record exactly at zip's own bound (65 572 bytes from the end) is counted.
    let mut far = SIG.to_vec();
    far.extend_from_slice(&[0; 18]);
    far[8..10].copy_from_slice(&60_000u16.to_le_bytes());
    far[10..12].copy_from_slice(&60_000u16.to_le_bytes());
    far.extend_from_slice(&[0; 65_572 - 22]);
    assert!(matches!(
        import_1pux(&far, Uuid::nil(), NOW),
        Err(ImportError::TooLarge(_))
    ));
}

/// Security review 2026-11-26 L-16: more than 100 000 active items is refused while items
/// are converted, with the bound named. The archive stays small (the items compress well).
#[test]
fn active_item_count_is_capped() {
    let items: Vec<Value> = (0..100_001).map(|_| json!({"state": "active"})).collect();
    let bytes = archive(&export(items));
    assert!(bytes.len() < 256 * 1024, "{}", bytes.len());
    let err = import_1pux(&bytes, Uuid::nil(), NOW).unwrap_err();
    assert!(
        matches!(&err, ImportError::TooLarge(m) if m == "import holds more than 100000 items"),
        "{err:?}"
    );
}

// ---------------------------------------------------------------------------------------------
// Security review 2026-11-28 M-08 (section titles are budgeted) and L-42 (secret kinds)
// ---------------------------------------------------------------------------------------------

fn section_item(title: &str, fields: usize) -> Value {
    let fields: Vec<Value> = (0..fields)
        .map(|i| json!({"title": format!("f{i}"), "id": format!("i{i}"), "value": {"string": "v"}}))
        .collect();
    json!({"state": "active", "categoryUuid": "001",
           "details": {"sections": [{"title": title, "fields": fields}]},
           "overview": {"title": "Wide"}})
}

#[test]
fn section_title_is_charged_once_per_field() {
    // 1 MiB title x 2 000 fields: 2 GiB if accepted; refused after the 64th field.
    let bytes = archive(&export(vec![section_item(&"S".repeat(1024 * 1024), 2_000)]));
    let start = std::time::Instant::now();
    let err = import_1pux(&bytes, Uuid::nil(), NOW).unwrap_err();
    assert!(
        matches!(&err, ImportError::TooLarge(m) if m.starts_with("the import is over its size budget of 64 MiB")),
        "{err:?}"
    );
    assert!(start.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn section_title_budget_boundary() {
    // 2 000 fields x (20 000-byte title + "fNNNN" + 1) stays under 64 MiB (about 40 MB) ...
    let ok = archive(&export(vec![section_item(&"S".repeat(20_000), 2_000)]));
    let items = import_1pux(&ok, Uuid::nil(), NOW).unwrap();
    assert_eq!(items[0].fields.len(), 2_000);
    assert!(
        items[0]
            .fields
            .iter()
            .all(|f| f.section.as_ref().is_some_and(|s| s.len() == 20_000))
    );
    // ... and 34 000 bytes each (68 MB) does not.
    let over = archive(&export(vec![section_item(&"S".repeat(34_000), 2_000)]));
    assert!(matches!(
        import_1pux(&over, Uuid::nil(), NOW),
        Err(ImportError::TooLarge(_))
    ));
}

#[test]
fn ssh_key_and_details_password_are_masked_fields() {
    let items = import_1pux(
        &archive(&export(vec![
            json!({"state": "active", "categoryUuid": "001",
               "details": {"sections": [{"title": "", "fields": [
                   {"title": "private key", "id": "k", "value": {"sshKey": {"privateKey": "-----BEGIN-----"}}}
               ]}]},
               "overview": {"title": "Server"}}),
            json!({"state": "active", "categoryUuid": "005",
               "details": {"password": "pw-from-details"},
               "overview": {"title": "Wifi"}}),
            json!({"state": "active", "categoryUuid": "001",
               "details": {"password": "ignored",
                   "loginFields": [{"value": "real", "designation": "password"}]},
               "overview": {"title": "Login"}}),
        ])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    let key = items[0].field("private key").unwrap();
    assert_eq!(key.kind, FieldKind::Password);
    assert!(key.value.expose_secret().contains("-----BEGIN-----"));
    let wifi = items[1].field("password").unwrap();
    assert_eq!(wifi.kind, FieldKind::Password);
    assert_eq!(wifi.value.expose_secret(), "pw-from-details");
    assert_eq!(val(&items[2], "password"), "real");
    assert_eq!(items[2].fields.len(), 1);
}

fn minimal_fields_item(fields: usize) -> Value {
    let list: Vec<Value> = (0..fields)
        .map(|_| json!({"title": "a", "value": {"string": "b"}}))
        .collect();
    json!({"state": "active", "categoryUuid": "001",
           "details": {"sections": [{"title": "", "fields": list}]},
           "overview": {"title": "Wide"}})
}

#[test]
fn per_item_field_cap_boundary() {
    let ok = import_1pux(
        &archive(&export(vec![minimal_fields_item(10_000)])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    assert_eq!(ok[0].fields.len(), 10_000);
    let err = import_1pux(
        &archive(&export(vec![minimal_fields_item(10_001)])),
        Uuid::nil(),
        NOW,
    )
    .unwrap_err();
    assert!(
        matches!(&err, ImportError::TooLarge(m) if m == "an item holds more than 10000 fields"),
        "{err:?}"
    );
}

#[test]
fn per_item_tag_cap_boundary() {
    let item = |n: usize| {
        let tags: Vec<String> = (0..n).map(|i| format!("t{i}")).collect();
        json!({"state": "active", "categoryUuid": "001", "details": {},
               "overview": {"title": "Tagged", "tags": tags}})
    };
    // 999 source tags + the template tag = 1 000.
    let ok = import_1pux(&archive(&export(vec![item(999)])), Uuid::nil(), NOW).unwrap();
    assert_eq!(ok[0].tags.len(), 1_000);
    let err = import_1pux(&archive(&export(vec![item(1_000)])), Uuid::nil(), NOW).unwrap_err();
    assert!(matches!(&err, ImportError::TooLarge(m) if m == "an item holds more than 1000 tags"));
}

/// Many minimal fields are charged for their element cost, not only their text: 27 items of
/// 10 000 one-letter fields fit the 64 MiB budget, 40 do not (the bytes of text alone would
/// be about 5 MiB).
#[test]
fn field_overhead_counts_toward_the_budget() {
    let items = |n: usize| {
        (0..n)
            .map(|_| minimal_fields_item(10_000))
            .collect::<Vec<_>>()
    };
    let ok = import_1pux(&archive(&export(items(20))), Uuid::nil(), NOW).unwrap();
    assert_eq!(ok.len(), 20);
    let err = import_1pux(&archive(&export(items(40))), Uuid::nil(), NOW).unwrap_err();
    assert!(
        matches!(&err, ImportError::TooLarge(m) if m.starts_with("the import is over its size budget of 64 MiB")),
        "{err:?}"
    );
}

#[test]
fn otpauth_value_in_a_text_field_is_masked() {
    let items = import_1pux(
        &archive(&export(vec![json!({"state": "active", "categoryUuid": "001",
            "details": {
                "loginFields": [{"value": "otpauth://totp/x?secret=ABC", "designation": "username"}],
                "sections": [{"title": "", "fields": [
                    {"title": "seed", "id": "s", "value": {"string": "OTPAUTH://totp/y?secret=DEF"}},
                    {"title": "2FA code", "id": "m", "value": {"string": "123456"}},
                    {"title": "Authenticator", "id": "a", "value": {"string": "x"}},
                    {"title": "Keyboard", "id": "k", "value": {"string": "x"}},
                    {"title": "plain", "id": "p", "value": {"string": "hello"}}
                ]}]},
            "overview": {"title": "Otp"}})])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    assert_eq!(
        items[0].field("username").unwrap().kind,
        FieldKind::Password
    );
    assert_eq!(items[0].field("seed").unwrap().kind, FieldKind::Password);
    assert_eq!(
        items[0].field("2FA code").unwrap().kind,
        FieldKind::Password
    );
    assert_eq!(
        items[0].field("Authenticator").unwrap().kind,
        FieldKind::Password
    );
    assert_eq!(items[0].field("Keyboard").unwrap().kind, FieldKind::Text);
    assert_eq!(items[0].field("plain").unwrap().kind, FieldKind::Text);
}

// ---------------------------------------------------------------------------------------------
// Re-review: unmapped JSON costs nothing, history streams, masking gaps
// ---------------------------------------------------------------------------------------------

fn raw_export(items: &str, extra: &str) -> Vec<u8> {
    let data = format!(
        r#"{{"accounts":[{{"vaults":[{{"attrs":{{}},"items":[{items}]}}]}}],"junk":{extra}}}"#
    );
    zip_with(&[("export.data", data.as_bytes())])
}

#[test]
fn unmapped_json_is_skipped_not_built() {
    // 300 000 `{"":0}` objects under an ignored key, in the root and inside an item and a field.
    let junk = format!("[{}]", vec![r#"{"":0}"#; 300_000].join(","));
    let item = format!(
        r#"{{"state":"active","junk":{junk},"overview":{{"title":"T","x":{junk}}},"details":{{"sections":[{{"title":"s","x":{junk},"fields":[{{"title":"a","value":{{"string":"b"}},"x":{junk}}}]}}]}}}}"#
    );
    let items = import_1pux(&raw_export(&item, &junk), Uuid::nil(), NOW).unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(val(&items[0], "a"), "b");
}

#[test]
fn a_million_history_values_keep_the_ten_newest() {
    // 200 000 values; times 1..=200 000 shuffled by a stride so the newest are not last.
    let hist: Vec<String> = (0..200_000u64)
        .map(|i| {
            let t = (i * 7919) % 200_000 + 1;
            format!(r#"{{"value":"v{t}","time":{t}}}"#)
        })
        .collect();
    let item = format!(
        r#"{{"state":"active","overview":{{"title":"H"}},"details":{{"passwordHistory":[{}]}}}}"#,
        hist.join(",")
    );
    let items = import_1pux(&raw_export(&item, "0"), Uuid::nil(), NOW).unwrap();
    let h: Vec<String> = items[0]
        .history
        .iter()
        .map(|e| e.value.expose_secret().clone())
        .collect();
    let want: Vec<String> = (0..10).map(|i| format!("v{}", 200_000 - i)).collect();
    assert_eq!(h, want);
}

#[test]
fn wrong_typed_values_read_as_absent() {
    let item = r#"{"state":"active","categoryUuid":5,"createdAt":"x","favIndex":-1,
        "overview":{"title":7,"url":[1],"tags":["a",1,null,{"x":1},"b"]},
        "details":{"loginFields":[1,"s",{"value":3,"designation":"username"}],
          "sections":"no","passwordHistory":{"a":1},"notesPlain":null,"password":true}}"#;
    let items = import_1pux(&raw_export(item, "0"), Uuid::nil(), NOW).unwrap();
    assert_eq!(items[0].title, "Untitled");
    assert_eq!(items[0].tags, ["login", "a", "b"]);
    assert!(items[0].fields.is_empty());
    assert!(!items[0].favorite);
}

#[test]
fn a_field_value_with_too_many_nodes_is_too_large() {
    let nodes = vec!["1"; 20_000].join(",");
    let item = format!(
        r#"{{"state":"active","details":{{"sections":[{{"fields":[{{"title":"a","value":{{"sshKey":[{nodes}]}}}}]}}]}}}}"#
    );
    assert!(matches!(
        import_1pux(&raw_export(&item, "0"), Uuid::nil(), NOW),
        Err(ImportError::TooLarge(m)) if m == "a field value holds too many elements"
    ));
}

#[test]
fn more_masking_names_and_url_typed_otpauth() {
    let masked = [
        "OTP",
        "tfa secret",
        "Two-Factor code",
        "2-factor seed",
        "two factor key",
        "Recovery codes",
        "backup code",
        "Backup Codes",
    ];
    let plain = [
        "hotpot",
        "Hotpot",
        "desktop key",
        "Keyboard",
        "Hotel",
        "TimeOtp-Period",
        "factor",
        "TFA",
        "two cars",
        "recovery email",
        "code",
    ];
    let field =
        |n: &str, id: usize| json!({"title": n, "id": format!("i{id}"), "value": {"string": "x"}});
    let mut fields: Vec<Value> = masked
        .iter()
        .chain(&plain)
        .enumerate()
        .map(|(i, n)| field(n, i))
        .collect();
    fields
        .push(json!({"title": "link", "id": "l", "value": {"url": "OtpAuth://totp/z?secret=ABC"}}));
    fields.push(json!({"title": "memo", "id": "m", "value": {"string": "otpauth://x"}}));
    let items = import_1pux(
        &archive(&export(vec![json!({"state": "active", "categoryUuid": "001",
            "details": {"sections": [{"title": "", "fields": fields}], "notesPlain": "otpauth://note"},
            "overview": {"title": "Names", "url": "otpauth://totp/u?secret=Z"}})])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    let item = &items[0];
    for n in masked {
        assert_eq!(item.field(n).unwrap().kind, FieldKind::Password, "{n}");
    }
    for n in plain {
        assert_eq!(item.field(n).unwrap().kind, FieldKind::Text, "{n}");
    }
    assert_eq!(item.field("link").unwrap().kind, FieldKind::Password);
    assert_eq!(item.field("memo").unwrap().kind, FieldKind::Password);
    assert_eq!(item.field("url").unwrap().kind, FieldKind::Password);
    assert_eq!(item.field("notes").unwrap().kind, FieldKind::Notes);
}

// ---------------------------------------------------------------------------------------------
// Security review 2026-11-28 follow-up: one item's typed tree is bounded while it is read;
// repeated keys keep their last value
// ---------------------------------------------------------------------------------------------

fn too_large(r: Result<Vec<Item>, ImportError>) -> String {
    match r {
        Err(ImportError::TooLarge(m)) => m,
        other => panic!("expected TooLarge, got {:?}", other.map(|v| v.len())),
    }
}

/// `items` is the raw JSON text of the vault's items array content.
fn raw_items(items: &str) -> Vec<u8> {
    raw_export(items, "0")
}

/// The reviewer's shapes (830 sections x 10 000 fields spelled `0` or `{}`) scaled down: the
/// field elements of all sections count toward one cap per item, whatever their type.
#[test]
fn field_elements_are_counted_across_sections_whatever_their_type() {
    for element in ["0", "{}", "null", r#""s""#, r#"{"title":"a"}"#] {
        let fields = vec![element; 4_000].join(",");
        let sections = vec![format!(r#"{{"fields":[{fields}]}}"#); 3].join(",");
        let item = format!(
            r#"{{"state":"active","details":{{"sections":[{sections}]}},"overview":{{}}}}"#
        );
        assert_eq!(
            too_large(import_1pux(&raw_items(&item), Uuid::nil(), NOW)),
            "an item holds more than 10000 fields",
            "{element}"
        );
    }
    // Login fields share the cap with section fields.
    let item = format!(
        r#"{{"state":"active","details":{{"loginFields":[{}],"sections":[{{"fields":[{}]}}]}}}}"#,
        vec!["0"; 5_001].join(","),
        vec!["0"; 5_000].join(",")
    );
    assert_eq!(
        too_large(import_1pux(&raw_items(&item), Uuid::nil(), NOW)),
        "an item holds more than 10000 fields"
    );
    // 10 000 sections spelled `0` are fine (nothing is built for them), 10 001 are not.
    let sections = |n: usize| {
        format!(
            r#"{{"state":"active","overview":{{"title":"S"}},"details":{{"sections":[{}]}}}}"#,
            vec!["0"; n].join(",")
        )
    };
    let items = import_1pux(&raw_items(&sections(10_000)), Uuid::nil(), NOW).unwrap();
    assert!(items[0].fields.is_empty());
    assert_eq!(
        too_large(import_1pux(&raw_items(&sections(10_001)), Uuid::nil(), NOW)),
        "an item holds more than 10000 sections"
    );
}

/// A limit fails the import at the element that passes it: the JSON behind it is never read,
/// so a document cut off right after is `TooLarge`, not `Malformed`.
#[test]
fn an_item_fails_as_soon_as_a_limit_is_passed() {
    let cut = |inner: String| {
        zip_with(&[(
            "export.data",
            format!(r#"{{"accounts":[{{"vaults":[{{"items":[{{"state":"active",{inner}"#)
                .as_bytes(),
        )])
    };
    let zeros = |n: usize| vec!["0"; n].join(",");
    for (inner, text) in [
        (
            format!(r#""details":{{"sections":[{{"fields":[{},"#, zeros(10_001)),
            "an item holds more than 10000 fields",
        ),
        (
            format!(
                r#""details":{{"sections":[{{"fields":[{}]}},{{"fields":[{},"#,
                zeros(6_000),
                zeros(4_001)
            ),
            "an item holds more than 10000 fields",
        ),
        (
            format!(r#""details":{{"sections":[{},"#, zeros(10_001)),
            "an item holds more than 10000 sections",
        ),
        (
            format!(r#""overview":{{"tags":[{},"#, zeros(1_001)),
            "an item holds more than 1000 tags",
        ),
    ] {
        assert_eq!(too_large(import_1pux(&cut(inner), Uuid::nil(), NOW)), text);
    }
}

/// The strings an item keeps while it is read are charged against what the budget has left:
/// after a first item takes about 60 MiB (a 30 000-byte section title copied into 2 000
/// fields), a second item's 8 MiB of notes is refused while it is read, before the rest of
/// the document (here cut off) is reached. The next import on the same thread starts clean.
#[test]
fn strings_kept_while_reading_are_charged_against_the_budget_room() {
    let big = section_item(&"S".repeat(30_000), 2_000).to_string();
    let data = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{big},{{"state":"active","details":{{"notesPlain":"{}","#,
        "n".repeat(8 << 20)
    );
    let m = too_large(import_1pux(
        &zip_with(&[("export.data", data.as_bytes())]),
        Uuid::nil(),
        NOW,
    ));
    assert_eq!(
        m,
        "the import is over its size budget of 64 MiB for the imported vault content (reached after 1 items)"
    );
    let items = import_1pux(
        &archive(&export(vec![
            json!({"state": "active", "details": {"notesPlain": "n".repeat(8 << 20)}}),
        ])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    assert_eq!(val(&items[0], "notes").len(), 8 << 20);
}

/// A field `value` keeps only the entry the importer uses, as text, not a tree (the reviewer's
/// 760 fields x 9 990 numbers held 411 MiB of `Value` nodes): the import is accepted with each
/// field's JSON text, exactly what the value-tree importer produced.
#[test]
fn wide_field_values_are_kept_as_their_text() {
    let numbers = format!("[{}]", vec!["0"; 9_990].join(","));
    let fields = vec![format!(r#"{{"title":"a","value":{{"string":{numbers}}}}}"#); 50].join(",");
    let item = format!(
        r#"{{"state":"active","overview":{{"title":"W"}},"details":{{"sections":[{{"fields":[{fields},
            {{"title":"o","value":{{"z":null,"string":{{"b":[1,2.5,"x"],"a":{{"k":true}},"b":null}}}}}}]}}]}}}}"#
    );
    let items = import_1pux(&raw_items(&item), Uuid::nil(), NOW).unwrap();
    let f = &items[0].fields;
    assert_eq!(f.len(), 51);
    assert!(f[..50].iter().all(|f| f.value.expose_secret() == &numbers));
    // Document order; the repeated `b` keeps its first position and its last value.
    assert_eq!(f[50].value.expose_secret(), r#"{"b":null,"a":{"k":true}}"#);
}

/// A key given twice keeps its last value, as the value-tree importer did (serde derive used
/// to reject the whole document); everything the earlier value charged is released first.
#[test]
fn repeated_keys_keep_the_last_value() {
    let one = |details: &str, overview: &str| {
        let item =
            format!(r#"{{"state":"active","overview":{{{overview}}},"details":{{{details}}}}}"#);
        import_1pux(&raw_items(&item), Uuid::nil(), NOW)
            .unwrap()
            .remove(0)
    };
    let it = one(
        r#""notesPlain":"first","notesPlain":"second""#,
        r#""title":"a","title":"b""#,
    );
    assert_eq!(
        (it.title.as_str(), val(&it, "notes").as_str()),
        ("b", "second")
    );
    let it = one(
        r#""sections":[{"fields":[{"title":"x","value":{"string":"1"}}]}],
           "sections":[{"fields":[{"title":"y","value":{"string":"2","string":"3"}}]}]"#,
        "",
    );
    assert_eq!(it.fields.len(), 1);
    assert_eq!(val(&it, "y"), "3");
    // A later null hides the earlier value; the next non-null key is used.
    let it = one(
        r#""sections":[{"fields":[{"title":"y","value":{"a":"1","b":"2","a":null}}]}]"#,
        "",
    );
    assert_eq!(val(&it, "y"), "2");

    // A repeated list does not double the caps: 6 000 fields twice is one list of 6 000 ...
    let list = vec![r#"{"title":"f","value":{"string":"v"}}"#; 6_000].join(",");
    let it = one(
        &format!(r#""sections":[{{"fields":[{list}]}}],"sections":[{{"fields":[{list}]}}]"#),
        "",
    );
    assert_eq!(it.fields.len(), 6_000);
    // ... and 999 tags twice is 999 tags.
    let tags = (0..999)
        .map(|i| format!(r#""t{i}""#))
        .collect::<Vec<_>>()
        .join(",");
    let it = one("", &format!(r#""tags":[{tags}],"tags":[{tags}]"#));
    assert_eq!(it.tags.len(), 1_000);

    // `items`, `vaults` and `accounts` twice: the items of the earlier list are dropped, and
    // so is their budget charge (two lists of ~40 MiB would not fit together).
    let big = section_item(&"S".repeat(20_000), 2_000).to_string();
    let small = r#"{"state":"active","overview":{"title":"last"}}"#;
    for data in [
        format!(r#"{{"accounts":[{{"vaults":[{{"items":[{big}],"items":[{big},{small}]}}]}}]}}"#),
        format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{big}]}}],"vaults":[{{"items":[{big},{small}]}}]}}]}}"#
        ),
        format!(
            r#"{{"accounts":[{{"vaults":[{{"items":[{big}]}}]}}],"accounts":[{{"vaults":[{{"items":[{big},{small}]}}]}}]}}"#
        ),
    ] {
        let items = import_1pux(
            &zip_with(&[("export.data", data.as_bytes())]),
            Uuid::nil(),
            NOW,
        )
        .unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[1].title, "last");
    }
    let data = r#"{"accounts":[{"vaults":[{"items":[{"state":"active","overview":{"title":"a"}}]}]}],"accounts":[]}"#;
    assert!(
        import_1pux(
            &zip_with(&[("export.data", data.as_bytes())]),
            Uuid::nil(),
            NOW
        )
        .unwrap()
        .is_empty()
    );
}

/// Security re-review 2026-11-29: a field `value` is read in document order whatever
/// serde_json's `preserve_order` feature says (the app's build has it on, the crate's own
/// tests off): the first non-null entry decides, a composite keeps its keys in document order,
/// and a repeated key keeps its first position with its last value.
#[test]
fn field_value_entries_follow_document_order() {
    let field = |value: &str| {
        let item = format!(
            r#"{{"state":"active","overview":{{"title":"O"}},"details":{{"sections":[{{"fields":[{{"title":"f","value":{value}}}]}}]}}}}"#
        );
        let mut items = import_1pux(&raw_items(&item), Uuid::nil(), NOW).unwrap();
        let f = items.remove(0).fields.remove(0);
        (f.value.expose_secret().clone(), f.kind)
    };
    assert_eq!(
        field(r#"{"string":"visible","concealed":"secret"}"#),
        ("visible".to_owned(), FieldKind::Text)
    );
    assert_eq!(
        field(r#"{"concealed":"secret","string":"visible"}"#),
        ("secret".to_owned(), FieldKind::Password)
    );
    assert_eq!(
        field(r#"{"address":{"street":"1 Main","city":"X","country":"Y"}}"#).0,
        r#"{"street":"1 Main","city":"X","country":"Y"}"#
    );
    // Repeated key: first position, last value. `string` stays ahead of `concealed` ...
    assert_eq!(
        field(r#"{"string":"a","concealed":"s","string":"b"}"#),
        ("b".to_owned(), FieldKind::Text)
    );
    // ... and a later null there lets the next entry decide.
    assert_eq!(
        field(r#"{"string":"a","concealed":"s","string":null}"#),
        ("s".to_owned(), FieldKind::Password)
    );
    // Inside a composite too.
    assert_eq!(
        field(r#"{"address":{"zip":"1","city":"X","zip":"2"}}"#).0,
        r#"{"zip":"2","city":"X"}"#
    );
}

/// Bug hunt 2026-11-30 F2 and its neighbours: every per-item cap sits exactly at its number,
/// counting elements of any type: N is accepted, N + 1 refused at that element.
#[test]
fn per_item_caps_are_exact_for_any_element_type() {
    let run = |overview: &str, details: &str| {
        let item = format!(
            r#"{{"state":"active","overview":{{"title":"C"{overview}}},"details":{{{details}}}}}"#
        );
        import_1pux(&raw_items(&item), Uuid::nil(), NOW)
    };
    let list = |n: usize, element: &str| vec![element; n].join(",");
    // Tags: 999 source elements (the template tag takes the 1 000th place).
    for (strings, others, ok) in [
        (998, 1, true),
        (999, 1, false),
        (0, 999, true),
        (0, 1_000, false),
    ] {
        let tags: Vec<String> = (0..strings)
            .map(|i| format!(r#""t{i}""#))
            .chain((0..others).map(|_| "7".to_owned()))
            .collect();
        let r = run(&format!(r#","tags":[{}]"#, tags.join(",")), "");
        if ok {
            assert_eq!(
                r.unwrap()[0].tags.len(),
                strings + 1,
                "{strings} + {others}"
            );
        } else {
            assert_eq!(
                too_large(r),
                "an item holds more than 1000 tags",
                "{strings} + {others}"
            );
        }
    }
    // Fields: 10 000 elements over `loginFields` and section `fields`, objects or not.
    let field = r#"{"title":"f","value":{"string":"v"}}"#;
    for (element, n, ok) in [
        (field, 10_000, true),
        (field, 10_001, false),
        ("0", 10_000, true),
        ("0", 10_001, false),
    ] {
        let r = run(
            "",
            &format!(
                r#""loginFields":[{}],"sections":[{{"fields":[{}]}}]"#,
                list(n / 2, "0"),
                list(n - n / 2, element)
            ),
        );
        if ok {
            r.unwrap();
        } else {
            assert_eq!(too_large(r), "an item holds more than 10000 fields");
        }
    }
    // Sections: 10 000, objects or not.
    for (element, n, ok) in [
        ("{}", 10_000, true),
        ("{}", 10_001, false),
        ("0", 10_000, true),
        ("0", 10_001, false),
    ] {
        let r = run("", &format!(r#""sections":[{}]"#, list(n, element)));
        if ok {
            r.unwrap();
        } else {
            assert_eq!(too_large(r), "an item holds more than 10000 sections");
        }
    }
    // A field value: 10 000 nodes (the array itself is one).
    for (elements, ok) in [(9_999, true), (10_000, false)] {
        let r = run(
            "",
            &format!(
                r#""sections":[{{"fields":[{{"title":"f","value":{{"string":[{}]}}}}]}}]"#,
                list(elements, "0")
            ),
        );
        if ok {
            r.unwrap();
        } else {
            assert_eq!(too_large(r), "a field value holds too many elements");
        }
    }
}

/// Security scan 2026-12-04: no import error, shown with `Display` or `Debug`, carries a
/// secret value from the input.
#[test]
fn import_errors_never_carry_secret_text() {
    const MARK: &str = "S3CR3T-MARKER-7f3a";
    let shown = |e: ImportError| format!("{e} | {e:?}");
    // Truncated JSON with the marker in a password, then invalid JSON after it.
    let broken = format!(
        r#"{{"accounts":[{{"vaults":[{{"items":[{{"details":{{"password":"{MARK}"}}}} oops"#
    );
    let e = import_1pux(
        &zip_with(&[("export.data", broken.as_bytes())]),
        Uuid::nil(),
        NOW,
    )
    .unwrap_err();
    assert!(!shown(e).contains(MARK));
    // A cap error raised inside an item that holds the marker: 10 001 login fields.
    let fields: Vec<Value> = (0..10_001)
        .map(|_| json!({"value": MARK, "designation": "password"}))
        .collect();
    let item = json!({"state":"active","overview":{"title":"t"},
        "details":{"loginFields": fields, "password": MARK}});
    let e = import_1pux(&archive(&export(vec![item])), Uuid::nil(), NOW).unwrap_err();
    let text = shown(e);
    assert!(text.contains("10000 fields"), "{text}");
    assert!(!text.contains(MARK));
    // CSV with invalid UTF-8 in the row that holds the marker.
    let mut bad = format!("title,password\nt,{MARK}").into_bytes();
    bad.extend_from_slice(b"\xff\n");
    let e = vault_core::import::import_csv(
        &bad,
        &vault_core::import::CsvMapping::default(),
        Uuid::nil(),
        NOW,
    )
    .unwrap_err();
    assert!(!shown(e).contains(MARK));
    let e = vault_core::import::import_csv(
        format!("title,password\nt,{MARK}\n").as_bytes(),
        &vault_core::import::CsvMapping {
            title: "nope".into(),
            ..Default::default()
        },
        Uuid::nil(),
        NOW,
    )
    .unwrap_err();
    assert!(!shown(e).contains(MARK));
}

fn history_item(title: &str, times: &[Value]) -> Value {
    let history: Vec<Value> = times
        .iter()
        .enumerate()
        .map(|(i, t)| json!({"value": format!("old{i}"), "time": t}))
        .collect();
    json!({"uuid": title, "state": "active", "categoryUuid": "001",
           "details": {"passwordHistory": history}, "overview": {"title": title}})
}

#[test]
fn history_times_never_lie_after_now() {
    let times = [
        json!(u64::MAX),
        json!(i64::MAX),
        json!(NOW / 1000 + 1),
        json!(0),
        json!(-5),
        json!(NOW / 1000 - 10),
    ];
    let items = import_1pux(
        &archive(&export(vec![history_item("h", &times)])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    let stamps: Vec<(String, u64)> = items[0]
        .history
        .iter()
        .map(|h| (h.value.expose_secret().clone(), h.replaced_at))
        .collect();
    assert!(stamps.iter().all(|(_, t)| *t <= NOW), "{stamps:?}");
    // Future, saturated and overflowing values become distinct stamps just under `now`, in
    // their order; the in-range one is unchanged, and zero and negative stay "unknown" (0).
    let at = |v: &str| stamps.iter().find(|(n, _)| n == v).unwrap().1;
    assert_eq!(
        (at("old0"), at("old1"), at("old2")),
        (NOW, NOW - 1, NOW - 2)
    );
    assert_eq!(at("old3"), 0);
    assert_eq!(at("old4"), 0);
    assert_eq!(at("old5"), NOW - 10_000);
    // Newest first stays sorted.
    assert!(stamps.windows(2).all(|w| w[0].1 >= w[1].1), "{stamps:?}");
}

#[test]
fn created_at_in_the_future_is_clamped_to_now() {
    let items = import_1pux(
        &archive(&export(vec![
            json!({"uuid": "f", "state": "active", "categoryUuid": "001",
                   "createdAt": NOW / 1000 + 1, "details": {}, "overview": {"title": "Future"}}),
            json!({"uuid": "m", "state": "active", "categoryUuid": "001",
                   "createdAt": u64::MAX, "details": {}, "overview": {"title": "Max"}}),
            json!({"uuid": "e", "state": "active", "categoryUuid": "001",
                   "createdAt": NOW / 1000, "details": {}, "overview": {"title": "Edge"}}),
            json!({"uuid": "p", "state": "active", "categoryUuid": "001",
                   "createdAt": NOW / 1000 - 5, "details": {}, "overview": {"title": "Past"}}),
        ])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    assert_eq!(
        items.iter().map(|i| i.created_at).collect::<Vec<_>>(),
        [Some(NOW), Some(NOW), Some(NOW), Some(NOW - 5_000)]
    );
}

/// The consequence of the saturated stamp: restoring a backup that held the item was refused
/// with `StampExhausted`.
#[test]
fn imported_history_does_not_block_a_restore() {
    let times = [json!(u64::MAX), json!(i64::MAX), json!(1)];
    let items = import_1pux(
        &archive(&export(vec![history_item("h", &times)])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    let mut v = common::new_vault();
    for item in items {
        v.insert(item, NOW);
    }
    let backup = common::unlock(&v.serialize()).unwrap();
    v.restore_content_from(&backup, vault_core::RestoreSource::SameKey, NOW + 1)
        .expect("restore must not hit a saturated stamp");
    let id = v.items().next().unwrap().id;
    let values: Vec<String> = v
        .get(id)
        .unwrap()
        .history
        .iter()
        .map(|h| h.value.expose_secret().clone())
        .collect();
    assert_eq!(values.len(), 3, "{values:?}");
    for want in ["old0", "old1", "old2"] {
        assert!(values.iter().any(|x| x == want), "{want} lost: {values:?}");
    }
}

#[test]
fn clamped_history_entries_get_distinct_stamps_and_delete_one_at_a_time() {
    let future: Vec<Value> = (0..5).map(|_| json!(u64::MAX)).collect();
    let mut times = future;
    times.push(json!(NOW / 1000 - 1)); // NOW - 1000, in range
    let items = import_1pux(
        &archive(&export(vec![history_item("h", &times)])),
        Uuid::nil(),
        NOW,
    )
    .unwrap();
    let hist = &items[0].history;
    let stamps: Vec<u64> = hist.iter().map(|h| h.replaced_at).collect();
    assert_eq!(
        stamps,
        [NOW, NOW - 1, NOW - 2, NOW - 3, NOW - 4, NOW - 1000],
        "distinct, descending, in-range one unchanged"
    );
    let order: Vec<String> = hist
        .iter()
        .map(|h| h.value.expose_secret().clone())
        .collect();
    assert_eq!(order, ["old0", "old1", "old2", "old3", "old4", "old5"]);

    let mut v = common::new_vault();
    let id = v.insert(items.into_iter().next().unwrap(), NOW);
    v.remove_history_entry(id, NOW - 2, NOW + 1).unwrap();
    let left: Vec<String> = v
        .get(id)
        .unwrap()
        .history
        .iter()
        .map(|h| h.value.expose_secret().clone())
        .collect();
    assert_eq!(left, ["old0", "old1", "old3", "old4", "old5"]);
}

/// Security scan 2026-12-05 #70: a password-typed field designated `username` is a secret.
#[test]
fn password_typed_username_is_sensitive() {
    let one = |login: &str| {
        let item = format!(
            r#"{{"state":"active","overview":{{"title":"t"}},"details":{{"loginFields":[{login}]}}}}"#
        );
        import_1pux(&raw_items(&item), Uuid::nil(), NOW)
            .unwrap()
            .remove(0)
    };
    let kind = |login: &str| {
        let it = one(login);
        let f = it.field("username").unwrap();
        assert_eq!(f.value.expose_secret(), "hunter2-secret");
        f.kind
    };
    let p = kind(r#"{"fieldType":"P","designation":"username","value":"hunter2-secret"}"#);
    assert_eq!(p, FieldKind::Password);
    assert!(p.is_sensitive());
    for login in [
        r#"{"fieldType":"T","designation":"username","value":"hunter2-secret"}"#,
        r#"{"designation":"username","value":"hunter2-secret"}"#,
        r#"{"fieldType":"E","designation":"username","value":"hunter2-secret"}"#,
    ] {
        assert_eq!(kind(login), FieldKind::Text, "{login}");
    }
    // Hand-made files: case and padding do not hide the secret; other types stay text.
    for ft in ["p", " P ", "\\tp\\n"] {
        let login =
            format!(r#"{{"fieldType":"{ft}","designation":"username","value":"hunter2-secret"}}"#);
        assert_eq!(kind(&login), FieldKind::Password, "{ft:?}");
    }
    for ft in ["T", "PP", "", "  "] {
        let login =
            format!(r#"{{"fieldType":"{ft}","designation":"username","value":"hunter2-secret"}}"#);
        assert_eq!(kind(&login), FieldKind::Text, "{ft:?}");
    }
    // A repeated fieldType takes the last value.
    assert_eq!(
        kind(
            r#"{"fieldType":"T","designation":"username","value":"hunter2-secret","fieldType":"P"}"#
        ),
        FieldKind::Password
    );
    assert_eq!(
        kind(
            r#"{"fieldType":"P","designation":"username","value":"hunter2-secret","fieldType":"T"}"#
        ),
        FieldKind::Text
    );
    // Designation `password` is unchanged whatever the type.
    let it = one(r#"{"fieldType":"T","designation":"password","value":"x"}"#);
    assert_eq!(it.field("password").unwrap().kind, FieldKind::Password);
}

/// Security scan 2026-12-05 finding 32: a typed card number never ends up visible and
/// outside the card rule.
fn number_item(category: &str, fields: Value) -> Item {
    import_1pux(
        &archive(&export(vec![
            json!({"state": "active", "categoryUuid": category,
            "details": {"sections": [{"title": "", "fields": fields}]},
            "overview": {"title": "c"}}),
        ])),
        Uuid::nil(),
        NOW,
    )
    .unwrap()
    .remove(0)
}

fn typed(n: &str) -> Value {
    json!({"title": "cc", "id": "x", "value": {"creditCardNumber": n}})
}

#[test]
fn a_second_typed_card_number_is_a_pin() {
    let it = number_item(
        "002",
        json!([typed("4111111111111111"), typed("5500000000000004")]),
    );
    let a = it.field("number").unwrap();
    assert_eq!(a.kind, FieldKind::Text);
    assert!(it.is_card_number(a));
    let b = it.field("number (2)").unwrap();
    assert_eq!(b.kind, FieldKind::Pin);
    assert!(b.kind.is_sensitive());
    for f in &it.fields {
        assert!(f.kind.is_sensitive() || it.is_card_number(f), "{}", f.name);
    }
    assert_eq!(
        it.fields
            .iter()
            .filter(|f| f.kind == FieldKind::Text)
            .count(),
        1
    );
}

#[test]
fn a_string_field_titled_number_before_a_typed_number() {
    let it = number_item(
        "002",
        json!([
            {"title": "number", "id": "n", "value": {"string": "plain"}},
            typed("4111111111111111")
        ]),
    );
    let s = it.field("number").unwrap();
    assert_eq!(
        (s.kind, val(&it, "number").as_str()),
        (FieldKind::Text, "plain")
    );
    assert!(it.is_card_number(s));
    let t = it.field("number (2)").unwrap();
    assert_eq!(t.kind, FieldKind::Pin);
    assert_eq!(t.value.expose_secret(), "4111111111111111");
}

#[test]
fn a_typed_card_number_on_a_login_is_a_pin() {
    let it = number_item("001", json!([typed("4111111111111111")]));
    assert_eq!(it.field("number").unwrap().kind, FieldKind::Pin);
    // A string field titled "number" on a login is not the typed kind: unchanged.
    let it = number_item(
        "001",
        json!([{"title": "number", "id": "n", "value": {"string": "plain"}}]),
    );
    assert_eq!(it.field("number").unwrap().kind, FieldKind::Text);
}

#[test]
fn an_ordinary_single_number_card_is_unchanged() {
    let it = number_item("002", json!([typed("4111111111111111")]));
    let f = it.field("number").unwrap();
    assert_eq!(f.kind, FieldKind::Text);
    assert!(it.is_card_number(f));
}

/// A tag over `MAX_IMPORTED_TAG_LEN` raw bytes (padding included) is dropped, whatever its
/// trimmed length; the item keeps its other tags and its template tag.
#[test]
fn over_long_tags_are_dropped() {
    use vault_core::import::MAX_IMPORTED_TAG_LEN as MAX;
    assert_eq!(MAX, 256);
    let ok = "a".repeat(MAX);
    let long = "b".repeat(MAX + 1);
    // 128 two-byte characters fit exactly, 129 do not.
    let two_ok = "é".repeat(128);
    let two_long = "é".repeat(129);
    // Padding counts: 256 raw bytes kept as given, 257 dropped though they trim to "x".
    let padded_ok = format!("{}x{}", " ".repeat(100), " ".repeat(MAX - 101));
    let padded_long = format!("{}x{}", " ".repeat(100), " ".repeat(MAX - 100));
    assert_eq!((padded_ok.len(), padded_long.len()), (MAX, MAX + 1));
    let blank_ok = " ".repeat(MAX);
    let blank_long = " ".repeat(MAX + 1);
    let huge = "Σ".repeat(4 * 1024 * 1024); // 8 MiB
    let huge_blank = " ".repeat(4 * 1024 * 1024);
    let item = json!({"state": "active", "categoryUuid": "001", "details": {},
        "overview": {"title": "T", "tags": ["first", long, ok, two_long, two_ok, padded_ok,
            padded_long, blank_ok, blank_long, huge, huge_blank, "last"]}});
    let items = import_1pux(&archive(&export(vec![item])), Uuid::nil(), NOW).unwrap();
    assert_eq!(
        items[0].tags,
        [
            "login",
            "first",
            ok.as_str(),
            two_ok.as_str(),
            padded_ok.as_str(),
            blank_ok.as_str(),
            "last"
        ]
    );
    assert!(items[0].tags.iter().all(|t| t.len() <= MAX));
}

/// A dropped tag is not charged to the budget: after an item that leaves about 6 MiB of room,
/// an item with an 8 MiB over-long tag still imports (charged, it would pass the 64 MiB budget).
#[test]
fn a_dropped_tag_is_not_charged_to_the_budget() {
    let big = section_item(&"S".repeat(30_000), 2_000);
    let tagged = json!({"state": "active", "categoryUuid": "001", "details": {},
        "overview": {"title": "T", "tags": ["z".repeat(8 << 20)]}});
    let items = import_1pux(&archive(&export(vec![big, tagged])), Uuid::nil(), NOW).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[1].tags, ["login"]);
}

/// A dropped tag still counts as an element toward the per-item tag cap.
#[test]
fn dropped_tags_count_toward_the_tag_cap() {
    let long = "x".repeat(257);
    let tags: Vec<&str> = (0..1_000).map(|_| long.as_str()).collect();
    let item = json!({"state": "active", "categoryUuid": "001", "details": {},
        "overview": {"title": "T", "tags": tags}});
    let err = import_1pux(&archive(&export(vec![item])), Uuid::nil(), NOW).unwrap_err();
    assert!(matches!(&err, ImportError::TooLarge(m) if m == "an item holds more than 1000 tags"));
}
