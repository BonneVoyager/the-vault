//! Generates the `inner_payload` and `import_1pux` seed corpora (written to the gitignored
//! corpus) and the committed seeds of `import_csv`, `totp_uri`, `attachment_blob` and
//! `export_csv_roundtrip` (written to `fuzz/seeds/`, deterministic, no fixture plaintext).
//! Usage: `seed <fixtures-dir> <corpus-dir> <seeds-dir>` (run via `fuzz/seed.sh`).
use serde_json::{Value, json};
use std::io::Write;
use std::path::Path;
use vault_core::attachment::seal;
use vault_core::format::{
    ManifestEntry, VALUE_ID_VERSION, VaultFile, encode_item_plain_for, encode_manifest_entries,
    item_record_digest, record_hash,
};
use vault_core::{HistoryTombstone, LockedVault, Rev, SecretString};

#[path = "../../fuzz_targets/common/attachment.rs"]
mod fixed_attachment;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let fixtures = Path::new(&args[1]);
    let corpus = Path::new(&args[2]);
    write_committed_seeds(Path::new(&args[3]));
    write_repeat_seeds(fixtures, Path::new(&args[3]));
    let inner = corpus.join("inner_payload");
    let pux = corpus.join("import_1pux");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::create_dir_all(&pux).unwrap();
    let pw = SecretString::new("correct horse battery staple".to_owned());
    for e in std::fs::read_dir(fixtures).unwrap() {
        let p = e.unwrap().path();
        if p.extension().and_then(|x| x.to_str()) != Some("vault") {
            continue;
        }
        let bytes = std::fs::read(&p).unwrap();
        // 2026-12-23 (removal of formats 1 to 4, package 5c): fixtures below 5 give no seed.
        if u16::from_be_bytes([bytes[4], bytes[5]]) < VALUE_ID_VERSION {
            continue;
        }
        let locked = LockedVault::parse(&bytes).unwrap();
        let v = locked.unlock(&pw).unwrap();
        let stem = p.file_stem().unwrap().to_str().unwrap().to_owned();
        for (i, item) in v.items_including_deleted().enumerate() {
            // The item's own payload at 5 (2026-12-23, package 5c: was the payload below 5).
            let out = encode_item_plain_for(VALUE_ID_VERSION, item).to_vec();
            std::fs::write(inner.join(format!("{stem}-item{i}")), out).unwrap();
            // The same item as a format 5 payload, where every field and entry must carry
            // an id: placeholder ids, one lineage pair and one marker, so the fuzzer starts
            // inside the version 5 decoder instead of at its first refusal.
            let rev = |n: usize| Rev::from_bytes([(n % 251) as u8; 16]);
            let mut five = item.clone();
            for (n, f) in five.fields.iter_mut().enumerate() {
                f.rev = Some(rev(n));
                f.prior = vec![(rev(n + 100), f.modified_at)];
            }
            for (n, h) in five.history.iter_mut().enumerate() {
                h.rev = Some(rev(n + 50));
            }
            five.removed_history_ids.push(HistoryTombstone {
                rev: rev(200),
                removed_at: five.modified_at,
            });
            let out = encode_item_plain_for(VALUE_ID_VERSION, &five).to_vec();
            std::fs::write(inner.join(format!("{stem}-item{i}-v5")), out).unwrap();
        }
        // The manifest plaintext exactly as the file's version shapes it (01 section 4):
        // `[id, modified_at, record_hash(, extras_digest)]`, rebuilt from the stored records.
        let file = VaultFile::parse(&bytes).unwrap();
        let version = file.header.format_version;
        let mut entries: Vec<ManifestEntry> = file
            .items
            .iter()
            .map(|r| ManifestEntry {
                id: r.id,
                modified_at: r.modified_at,
                record_hash: record_hash(version, &r.nonce, &r.ct),
                extras_digest: item_record_digest(version, &r.extras),
            })
            .collect();
        entries.sort_by_key(|e| e.id);
        let out = encode_manifest_entries(&entries);
        std::fs::write(inner.join(format!("{stem}-manifest")), out).unwrap();
    }
    for (name, data) in [
        ("sample", sample()),
        ("empty", json!({"accounts": []})),
        ("zero-items", export(vec![])),
    ] {
        std::fs::write(pux.join(format!("{name}.1pux")), archive(&data)).unwrap();
    }
}

fn archive(data: &Value) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = zip::write::SimpleFileOptions::default();
    for (name, d) in [
        ("export.attributes", b"{}".to_vec()),
        ("export.data", data.to_string().into_bytes()),
    ] {
        w.start_file(name, opts).unwrap();
        w.write_all(&d).unwrap();
    }
    w.finish().unwrap().into_inner()
}

fn export(items: Vec<Value>) -> Value {
    json!({"accounts": [{"vaults": [{"attrs": {}, "items": items}]}]})
}

// Mirrors crates/vault-core/tests/onepux.rs `sample()`.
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

/// End offset of the definite-length CBOR item at `pos` (the fixtures are canonical).
fn cbor_end(b: &[u8], pos: usize) -> usize {
    let (major, arg, hlen) = cbor_head(b, pos);
    let body = pos + hlen;
    match major {
        6 => cbor_end(b, body),
        0 | 1 | 7 => body,
        2 | 3 => body + arg,
        4 => (0..arg).fold(body, |p, _| cbor_end(b, p)),
        5 => (0..2 * arg).fold(body, |p, _| cbor_end(b, p)),
        _ => unreachable!(),
    }
}

/// `(major type, argument, head length)` of the definite head at `pos`.
fn cbor_head(b: &[u8], pos: usize) -> (u8, usize, usize) {
    let (major, info) = (b[pos] >> 5, b[pos] & 31);
    match info {
        0..=23 => (major, usize::from(info), 1),
        24 => (major, usize::from(b[pos + 1]), 2),
        25 => (
            major,
            usize::from(u16::from_be_bytes([b[pos + 1], b[pos + 2]])),
            3,
        ),
        26 => (
            major,
            u32::from_be_bytes(b[pos + 1..pos + 5].try_into().unwrap()) as usize,
            5,
        ),
        27 if major == 0 || major == 7 => (major, 0, 9),
        _ => panic!("fixture head not handled"),
    }
}

/// Start of the value of text key `key` in the map at `map`.
fn map_value(b: &[u8], map: usize, key: &str) -> usize {
    let (major, n, hlen) = cbor_head(b, map);
    assert_eq!(major, 5);
    let mut p = map + hlen;
    for _ in 0..n {
        let k_end = cbor_end(b, p);
        if b[p] == 0x60 | key.len() as u8 && &b[p + 1..k_end] == key.as_bytes() {
            return k_end;
        }
        p = cbor_end(b, k_end);
    }
    panic!("no key {key}");
}

/// The map at `map` with one more entry appended: the same known key a second time.
/// `wide` spells the key as an indefinite-length text string. Returns the new buffer.
fn repeat_key(b: &[u8], map: usize, key: &str, wide: bool) -> Vec<u8> {
    let (major, n, hlen) = cbor_head(b, map);
    assert!(major == 5 && hlen == 1 && n < 23);
    let end = cbor_end(b, map);
    let mut out = b[..map].to_vec();
    out.push(0xa0 | (n as u8 + 1));
    out.extend_from_slice(&b[map + 1..end]);
    if wide {
        out.extend_from_slice(&[0x7f, 0x60 | key.len() as u8]);
        out.extend_from_slice(key.as_bytes());
        out.push(0xff);
    } else {
        out.push(0x60 | key.len() as u8);
        out.extend_from_slice(key.as_bytes());
    }
    out.push(0x00); // the value is irrelevant: the key is the repeat
    out.extend_from_slice(&b[end..]);
    out
}

/// One file per covered map (header, `kdf`, a slot, an item record, the manifest record),
/// each with one known key repeated, plus the wide spelling of the key for two of them.
/// 2026-12-23 (removal of formats 1 to 4, package 5c): the base was `v3-basic.vault`.
fn write_repeat_seeds(fixtures: &Path, seeds: &Path) {
    let base = std::fs::read(fixtures.join("v5-basic.vault")).unwrap();
    let header_len = u32::from_be_bytes(base[6..10].try_into().unwrap()) as usize;
    let header = 10;
    let body = 10 + header_len;
    let first_record = body + cbor_head(&base, body).2;
    let mut last_record = first_record;
    let records = cbor_head(&base, body).1;
    for _ in 1..records {
        last_record = cbor_end(&base, last_record);
    }
    let in_header = |f: &dyn Fn(&[u8]) -> usize, key: &str, wide: bool| {
        let at = f(&base);
        let mut out = repeat_key(&base, at, key, wide);
        let new_len = (header_len + out.len() - base.len()) as u32;
        out[6..10].copy_from_slice(&new_len.to_be_bytes());
        out
    };
    let kdf = |b: &[u8]| map_value(b, header, "kdf");
    let slot = |b: &[u8]| {
        let slots = map_value(b, header, "slots");
        slots + cbor_head(b, slots).2
    };
    let dir = seeds.join("vault_parse");
    std::fs::create_dir_all(&dir).unwrap();
    let put = |name: &str, bytes: Vec<u8>| std::fs::write(dir.join(name), bytes).unwrap();
    put(
        "dup-header-vault_id.vault",
        in_header(&|_| header, "vault_id", false),
    );
    put(
        "dup-header-vault_id-wide.vault",
        in_header(&|_| header, "vault_id", true),
    );
    put("dup-kdf-alg.vault", in_header(&kdf, "alg", false));
    put("dup-slot-id.vault", in_header(&slot, "id", false));
    put("dup-slot-id-wide.vault", in_header(&slot, "id", true));
    put(
        "dup-record-t.vault",
        repeat_key(&base, first_record, "t", false),
    );
    put(
        "dup-record-id-wide.vault",
        repeat_key(&base, first_record, "id", true),
    );
    put(
        "dup-manifest-t.vault",
        repeat_key(&base, last_record, "t", false),
    );
}

/// The committed seeds. Every file is deterministic, so rerunning leaves `git status` clean.
fn write_committed_seeds(seeds: &Path) {
    let put = |target: &str, name: &str, bytes: &[u8]| {
        let dir = seeds.join(target);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(name), bytes).unwrap();
    };

    write_json_seeds(seeds);

    put("vault_unlock_key", "no-patch.bin", b"");
    put("vault_unlock_key", "one-patch.bin", &[0x40, 0x00, 0x01]);

    put(
        "import_csv",
        "three-rows-csv.txt",
        b"title,username,password,url,notes,totp\n\
          Example,alice,s3cret,https://example.com,some notes,\n\
          \"Quoted, title\",bob,\"p\"\"w\nd\",https://b.test,'=SUM(A1),otpauth://totp/B:bob?secret=JBSWY3DPEHPK3PXP\n\
          Note only,,,,\"line1\nline2\",\n",
    );

    put(
        "totp_uri",
        "basic.txt",
        b"otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example",
    );
    put(
        "totp_uri",
        "sha256-8-digits-60s.txt",
        b"otpauth://totp/ACME%20Co:john?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ\
          &issuer=ACME%20Co&algorithm=SHA256&digits=8&period=60",
    );

    // Sealed under the reference `attachment_blob` derives from the blob length (one chunk,
    // `size = len - 16`), so the target decrypts it successfully.
    let plain = b"attachment seed: one short chunk sealed under the fixed fuzz reference.\n";
    let r = fixed_attachment::fixed_ref(plain.len() + 16);
    let mut blob = Vec::new();
    seal(fixed_attachment::VAULT_ID, r, &plain[..], &mut blob).unwrap();
    put("attachment_blob", "sealed-one-chunk.bin", &blob);

    // Layout: see `fuzz_targets/export_csv_roundtrip.rs`. Kinds index `FieldKind::ALL`
    // (0 text, 1 password, 3 totp, 4 url, 5 notes, 6 email); names index `NAMES`.
    let mut one = vec![1u8];
    item(&mut one, "Example", &[(6, 0, "alice"), (1, 1, "s3cret")]);
    put("export_csv_roundtrip", "one-login.bin", &one);
    let mut three = vec![3u8];
    item(
        &mut three,
        "=formula, \"quoted\"",
        &[
            (0, 0, "-user"),
            (1, 1, "p\nw,d"),
            (4, 2, "https://x.test"),
            (3, 4, "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ"),
        ],
    );
    item(&mut three, "Note", &[(5, 3, "line1\r\nline2")]);
    item(&mut three, "", &[]);
    put("export_csv_roundtrip", "three-items.bin", &three);
}

/// Append one item in the `export_csv_roundtrip` input layout.
fn item(out: &mut Vec<u8>, title: &str, fields: &[(u8, u8, &str)]) {
    out.push(u8::try_from(title.len()).unwrap());
    out.extend_from_slice(title.as_bytes());
    out.push(u8::try_from(fields.len()).unwrap());
    for (kind, name, value) in fields {
        out.extend_from_slice(&[*kind, *name, u8::try_from(value.len()).unwrap()]);
        out.extend_from_slice(value.as_bytes());
    }
}

/// Seeds of `import_1pux_json`: the bare `export.data` JSON, built from literals.
fn write_json_seeds(seeds: &Path) {
    let dir = seeds.join("import_1pux_json");
    std::fs::create_dir_all(&dir).unwrap();
    let put = |name: &str, text: String| std::fs::write(dir.join(name), text).unwrap();
    let item = |category: &str, details: Value, overview: Value| {
        json!({"uuid": "u1", "favIndex": 0, "createdAt": 1, "updatedAt": 2, "state": "active",
               "categoryUuid": category, "details": details, "overview": overview})
    };
    put("sample.json", sample().to_string());
    put(
        "minimal-login.json",
        export(vec![item(
            "001",
            json!({"loginFields": [
                {"value": "alice", "name": "u", "fieldType": "T", "designation": "username"},
                {"value": "pw", "name": "p", "fieldType": "P", "designation": "password"}]}),
            json!({"title": "Login", "url": "https://example.com"}),
        )])
        .to_string(),
    );
    put(
        "note.json",
        export(vec![item(
            "003",
            json!({"notesPlain": "line1\nline2"}),
            json!({"title": "Note", "tags": ["a", "b"]}),
        )])
        .to_string(),
    );
    put(
        "card-numeric.json",
        export(vec![item(
            "002",
            json!({"sections": [{"title": "", "fields": [
                {"title": "number", "id": "ccnum", "value": {"creditCardNumber": "4111111111111111"}},
                {"title": "expiry date", "id": "expiry", "value": {"monthYear": 202912}},
                {"title": "since", "id": "d", "value": {"date": 1_700_000_000}},
                {"title": "pin", "id": "pin", "value": {"concealed": "1234"}}]}]}),
            json!({"title": "Card"}),
        )])
        .to_string(),
    );
    put(
        "ssh-key-composite.json",
        export(vec![item(
            "110",
            json!({"sections": [{"title": "Key", "fields": [
                {"title": "private key", "id": "pk", "value": {"sshKey": {
                    "privateKey": "-----BEGIN EXAMPLE-----\nAAAA\n-----END EXAMPLE-----",
                    "metadata": {"publicKey": "ssh-ed25519 AAAA", "fingerprint": "SHA256:xxxx",
                                 "keyType": "Ed25519"}}}},
                {"title": "address", "id": "ad", "value": {"address": {"street": "1 Road",
                    "city": "Town", "country": "xx"}}},
                {"title": "phone", "id": "ph", "value": {"phone": "+1 555 0100"}}]}]}),
            json!({"title": "SSH"}),
        )])
        .to_string(),
    );
    put(
        "escapes.json",
        concat!(
            r#"{"accounts":[{"vaults":[{"attrs":{},"items":[{"uuid":"e","state":"active","#,
            r#""categoryUuid":"003","details":{"notesPlain":"tab\there \"q\" \\ \/ \u00e9 \ud83d\ude00 \u0000"},"#,
            r#""overview":{"title":"\u202eesc\n"}}]}]}]}"#
        )
        .to_string(),
    );
    put(
        "exponent-numbers.json",
        concat!(
            r#"{"accounts":[{"vaults":[{"attrs":{},"items":[{"uuid":"n","state":"active","#,
            r#""categoryUuid":"001","createdAt":1e3,"updatedAt":2.5E+2,"favIndex":-1e0,"#,
            r#""details":{"passwordHistory":[{"value":"o","time":1e10},{"value":"p","time":18446744073709551615}],"#,
            r#""sections":[{"title":"s","fields":[{"title":"d","id":"d","value":{"date":1.7e9}},"#,
            r#"{"title":"m","id":"m","value":{"monthYear":2.02912e5}}]}]},"overview":{"title":"N"}}]}]}]}"#
        )
        .to_string(),
    );
    // Deep nesting inside an ignored key and inside a field value, below serde_json's depth
    // limit of 128 (the recursion limit is what the reader must survive).
    let deep = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
    put(
        "deep-ignored.json",
        format!(
            r#"{{"accounts":[{{"vaults":[{{"attrs":{{}},"items":[{{"uuid":"d","state":"active","categoryUuid":"003","unknown":{},"details":{{"notesPlain":"x"}},"overview":{{"title":"Deep"}}}}]}}]}}]}}"#,
            deep(120)
        ),
    );
    put(
        "deep-value.json",
        format!(
            r#"{{"accounts":[{{"vaults":[{{"attrs":{{}},"items":[{{"uuid":"d","state":"active","categoryUuid":"001","details":{{"sections":[{{"title":"s","fields":[{{"title":"f","id":"f","value":{{"string":"ok","other":{}}}}}]}}]}},"overview":{{"title":"Deep"}}}}]}}]}}]}}"#,
            deep(120)
        ),
    );
}
