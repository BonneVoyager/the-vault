//! Import / export (02 "import / export"): CSV round trip, 1PUX hostile inputs.
use secrecy::ExposeSecret;
use spec_checks::*;
use std::io::Write;
use uuid::Uuid;
use vault_core::import::*;
use vault_core::*;

fn field<'a>(it: &'a Item, name: &str) -> Option<&'a str> {
    it.fields
        .iter()
        .find(|f| f.name == name)
        .map(|f| f.value.expose_secret().as_str())
}

/// 02: export_csv -> import_csv round trip; imported items get fresh ids, modified_at = now,
/// device_id of the importer.
#[test]
fn i01_csv_round_trip() {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw("p"), KdfParams::for_tests(), dev);
    let nasty = [
        "plain",
        "comma, inside",
        "quote \" inside",
        "new\nline",
        "  spaces  ",
        "\u{1F511} unicode",
        "=cmd|' /C calc'!A0",
        "",
    ];
    let mut ids = vec![];
    for (i, s) in nasty.iter().enumerate() {
        let mut it = Item::new(format!("T{i} {s}"), dev, 1);
        it.fields
            .push(Field::new("username", FieldKind::Text, pw(s), 1));
        it.fields.push(Field::new(
            "password",
            FieldKind::Password,
            pw(&format!("pw{s}")),
            1,
        ));
        it.fields.push(Field::new(
            "url",
            FieldKind::Url,
            pw("https://example.com/a?b=c,d"),
            1,
        ));
        it.fields.push(Field::new(
            "notes",
            FieldKind::Notes,
            pw(&format!("note {s}")),
            1,
        ));
        ids.push(v.insert(it, 1));
    }
    let dead = v.insert(Item::new("deleted one", dev, 1), 1);
    v.delete(dead, 2).unwrap();
    let out = export::export_csv(&v);
    let text = String::from_utf8(out.0.clone()).unwrap();
    assert!(!text.contains("deleted one"), "tombstones exported");
    let importer = Uuid::new_v4();
    let items = import_csv(&out.0, &CsvMapping::default(), importer, 777).unwrap_or_else(|e| {
        panic!(
            "default mapping cannot read our own export: {e:?}\nheader: {}",
            text.lines().next().unwrap_or("")
        )
    });
    assert_eq!(
        items.len(),
        nasty.len(),
        "header: {}",
        text.lines().next().unwrap_or("")
    );
    for it in &items {
        assert!(!ids.contains(&it.id), "fresh ids");
        assert_eq!(it.device_id, importer);
        assert_eq!(it.modified_at, 777);
    }
    for (i, s) in nasty.iter().enumerate() {
        let it = items
            .iter()
            .find(|x| x.title == format!("T{i} {s}"))
            .unwrap_or_else(|| panic!("title T{i} lost"));
        assert_eq!(field(it, "username").unwrap_or(""), *s, "username {i}");
        assert_eq!(
            field(it, "password").unwrap_or(""),
            format!("pw{s}"),
            "password {i}"
        );
        assert_eq!(
            field(it, "notes").unwrap_or(""),
            format!("note {s}"),
            "notes {i}"
        );
    }
}

/// Hostile CSV: never panic.
#[test]
fn i02_csv_hostile() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        b"\xff\xfe\x00garbage".to_vec(),
        b"title,username\n\"unterminated".to_vec(),
        b"a,b,c\n1\n1,2,3,4,5,6,7,8\n".to_vec(),
        format!("title,password\n{},x\n", "y".repeat(5_000_000)).into_bytes(),
        b"\xef\xbb\xbftitle,username,password\nBOM,u,p\n".to_vec(),
        std::iter::repeat_n(b'\n', 100_000).collect(),
    ];
    for c in cases {
        let r = std::panic::catch_unwind(|| {
            import_csv(&c, &CsvMapping::default(), Uuid::new_v4(), 1).map(|v| v.len())
        });
        assert!(
            r.is_ok(),
            "panic on {:?}",
            String::from_utf8_lossy(&c[..c.len().min(40)])
        );
    }
}

fn zip_with(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .large_file(true);
        for (n, d) in entries {
            z.start_file(*n, opt).unwrap();
            z.write_all(d).unwrap();
        }
        z.finish().unwrap();
    }
    buf.into_inner()
}

/// 1PUX hostile archives: no panic, bounded memory/time (child process).
#[test]
fn i03_1pux_hostile() {
    let d = tempdir();
    let mut cases: Vec<(&str, Vec<u8>)> = vec![
        ("not a zip", b"hello".to_vec()),
        ("empty zip", zip_with(&[])),
        ("no export.data", zip_with(&[("other.txt", b"x")])),
        ("bad json", zip_with(&[("export.data", b"{not json")])),
        (
            "wrong shape",
            zip_with(&[("export.data", br#"{"accounts": 5}"#)]),
        ),
        ("deep json", zip_with(&[("export.data", &[b'['; 200_000])])),
        (
            "null item",
            zip_with(&[(
                "export.data",
                br#"{"accounts":[{"vaults":[{"items":[null]}]}]}"#,
            )]),
        ),
    ];
    // ~2 GB of zeros in export.data compresses to ~2 MB: a decompression bomb
    let mut big = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut big);
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated)
            .large_file(true);
        z.start_file("export.data", opt).unwrap();
        let chunk = vec![b' '; 1 << 20];
        for _ in 0..2048 {
            z.write_all(&chunk).unwrap();
        }
        z.finish().unwrap();
    }
    cases.push(("2 GB decompression bomb", big.into_inner()));
    let mut bad = vec![];
    for (name, bytes) in cases {
        let p = d.path().join("x.1pux");
        std::fs::write(&p, &bytes).unwrap();
        let (out, st) = run_child("open_1pux", &[p.to_str().unwrap()], 60, 1024);
        // lenient schema handling may return OK 0 for well-formed but odd JSON; never a panic/OOM
        let lenient_ok = matches!(name, "wrong shape" | "null item") && out == "OK 0";
        if !(st.starts_with("exit0") && (out.starts_with("ERR") || lenient_ok)) {
            bad.push(format!("{name}: {st} {out}"));
        } else {
            eprintln!("{name}: {st}");
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// Added during the code-read pass. 02 import_1pux "zip + JSON" sets no input limit; the core
/// reads only `export.data`. A 1Password export carries document attachments under `files/`, so
/// a legitimate archive can exceed 64 MiB while its `export.data` is small. The core must import
/// it (the app and CLI wrappers are checked by code read: both refuse any file over 64 MiB).
/// Restored 2026-11-29 from the deleted `kdbx_hostile.rs` (KeePass import removed, owner
/// decision 2026-11-29); unchanged, it never involved KeePass.
#[test]
fn kh03_large_1pux_with_files_imports_in_core() {
    let json = br#"{"accounts":[{"vaults":[{"items":[{"uuid":"a1","createdAt":1700000000,"updatedAt":1700000000,"state":"active","categoryUuid":"001","details":{"loginFields":[{"designation":"username","value":"u"},{"designation":"password","value":"p"}],"notesPlain":"","sections":[],"passwordHistory":[]},"overview":{"title":"Big export","url":"https://x.example"}}]}]}]}"#;
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut z = zip::ZipWriter::new(&mut buf);
        let stored = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored)
            .large_file(true);
        z.start_file("export.data", stored).unwrap();
        z.write_all(json).unwrap();
        z.start_file("files/scan.pdf", stored).unwrap();
        let chunk: Vec<u8> = (0..1u32 << 20).map(|i| (i % 251) as u8).collect();
        for _ in 0..70 {
            z.write_all(&chunk).unwrap();
        }
        z.finish().unwrap();
    }
    let bytes = buf.into_inner();
    assert!(bytes.len() as u64 > 64 * 1024 * 1024);
    let d = tempdir();
    let p = d.path().join("big.1pux");
    std::fs::write(&p, &bytes).unwrap();
    let (out, st) = run_child("open_1pux", &[p.to_str().unwrap()], 120, 2000);
    eprintln!("70 MiB 1pux: {out} [{st}]");
    assert_eq!(out, "OK 1", "{st}");
}
