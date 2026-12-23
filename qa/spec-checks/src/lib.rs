//! Shared helpers for spec checks. Temp dirs live under qa/spec-checks/tmp/.
use std::path::PathBuf;

pub fn tmp_root() -> PathBuf {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tmp");
    std::fs::create_dir_all(&p).unwrap();
    p
}

pub fn tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("chk-")
        .tempdir_in(tmp_root())
        .unwrap()
}

pub fn pw(s: &str) -> secrecy::SecretString {
    secrecy::SecretString::new(s.to_string())
}

/// Runs `f` on a thread; returns None if it does not finish within `secs`.
pub fn with_timeout<T: Send + 'static>(
    secs: u64,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(std::time::Duration::from_secs(secs)).ok()
}

// ---------------------------------------------------------------------------
// Independent decoder for the 01-vault-format.md layout (no vault-core code).
// ---------------------------------------------------------------------------
pub use ciborium::Value;

pub struct RawFile {
    pub version: u16,
    pub header_len: u32,
    pub header_bytes: Vec<u8>,
    pub header: Value,
    pub body_bytes: Vec<u8>,
    pub body: Vec<Value>,
}

/// 01 §1: magic(4) | version u16 BE | header_len u32 BE | header CBOR | body CBOR array.
pub fn split(bytes: &[u8]) -> RawFile {
    assert_eq!(&bytes[0..4], b"RVLT", "01 §1 magic");
    let version = u16::from_be_bytes([bytes[4], bytes[5]]);
    let header_len = u32::from_be_bytes([bytes[6], bytes[7], bytes[8], bytes[9]]);
    let hend = 10 + header_len as usize;
    let header_bytes = bytes[10..hend].to_vec();
    let header: Value = ciborium::from_reader(&header_bytes[..]).unwrap();
    let body_bytes = bytes[hend..].to_vec();
    let body: Value = ciborium::from_reader(&body_bytes[..]).unwrap();
    let body = match body {
        Value::Array(a) => a,
        _ => panic!("body is not an array"),
    };
    RawFile {
        version,
        header_len,
        header_bytes,
        header,
        body_bytes,
        body,
    }
}

pub fn join(version: u16, header: &Value, body: &[Value]) -> Vec<u8> {
    let mut h = Vec::new();
    ciborium::into_writer(header, &mut h).unwrap();
    let mut out = b"RVLT".to_vec();
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(h.len() as u32).to_be_bytes());
    out.extend_from_slice(&h);
    ciborium::into_writer(&Value::Array(body.to_vec()), &mut out).unwrap();
    out
}

pub fn enc(v: &Value) -> Vec<u8> {
    let mut o = Vec::new();
    ciborium::into_writer(v, &mut o).unwrap();
    o
}

pub fn get<'a>(m: &'a Value, k: &str) -> Option<&'a Value> {
    match m {
        Value::Map(e) => e
            .iter()
            .find(|(kk, _)| kk.as_text() == Some(k))
            .map(|(_, v)| v),
        _ => None,
    }
}
pub fn get_mut<'a>(m: &'a mut Value, k: &str) -> Option<&'a mut Value> {
    match m {
        Value::Map(e) => e
            .iter_mut()
            .find(|(kk, _)| kk.as_text() == Some(k))
            .map(|(_, v)| v),
        _ => None,
    }
}
pub fn bytes_of(v: &Value) -> Vec<u8> {
    v.as_bytes().unwrap().clone()
}
pub fn u64_of(v: &Value) -> u64 {
    let i: i128 = v.as_integer().unwrap().into();
    i as u64
}
pub fn set(m: &mut Value, k: &str, v: Value) {
    if let Some(x) = get_mut(m, k) {
        *x = v;
    } else if let Value::Map(e) = m {
        e.push((Value::Text(k.into()), v));
    }
}

/// RFC 8949 §4.2.1 canonical map: keys sorted by their encoded bytes, recursively; minimal ints
/// are implied by ciborium's encoder, so we check key order and that re-encoding is identical.
pub fn is_canonical(v: &Value) -> bool {
    match v {
        Value::Map(e) => {
            let keys: Vec<Vec<u8>> = e.iter().map(|(k, _)| enc(k)).collect();
            keys.windows(2).all(|w| w[0] < w[1])
                && e.iter().all(|(k, v)| is_canonical(k) && is_canonical(v))
        }
        Value::Array(a) => a.iter().all(is_canonical),
        Value::Tag(_, b) => is_canonical(b),
        _ => true,
    }
}

pub mod indep {
    //! Independent crypto from 01 §2-§4, built on RustCrypto crates directly.
    use super::*;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};

    pub fn kek_password(password_nfc: &str, salt: &[u8], m: u32, t: u32, p: u32) -> [u8; 32] {
        let params = argon2::Params::new(m, t, p, Some(32)).unwrap();
        let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
        let mut out = [0u8; 32];
        a.hash_password_into(password_nfc.as_bytes(), salt, &mut out)
            .unwrap();
        out
    }
    pub fn hkdf(vault_key: &[u8], vault_id: &[u8], info: &str) -> [u8; 32] {
        let h = hkdf::Hkdf::<sha2::Sha256>::new(Some(vault_id), vault_key);
        let mut o = [0u8; 32];
        h.expand(info.as_bytes(), &mut o).unwrap();
        o
    }
    pub fn open(key: &[u8], nonce: &[u8], ct: &[u8], aad: &[u8]) -> Option<Vec<u8>> {
        let c = XChaCha20Poly1305::new_from_slice(key).unwrap();
        c.decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
            .ok()
    }
    pub fn seal(key: &[u8], nonce: &[u8], pt: &[u8], aad: &[u8]) -> Vec<u8> {
        let c = XChaCha20Poly1305::new_from_slice(key).unwrap();
        c.encrypt(XNonce::from_slice(nonce), Payload { msg: pt, aad })
            .unwrap()
    }
    pub fn slot_aad(version: u16, vault_id: &[u8], slot_id: &[u8], kind: &str) -> Vec<u8> {
        let mut a = b"RVLT".to_vec();
        a.extend_from_slice(&version.to_be_bytes());
        a.extend_from_slice(vault_id);
        a.extend_from_slice(slot_id);
        a.extend_from_slice(kind.as_bytes());
        a
    }
    pub fn item_aad(vault_id: &[u8], id: &[u8], modified_at: u64, version: u16) -> Vec<u8> {
        let mut a = vault_id.to_vec();
        a.extend_from_slice(id);
        a.extend_from_slice(&modified_at.to_be_bytes());
        a.extend_from_slice(&version.to_be_bytes());
        a
    }
    /// 01 §4 manifest AAD: `vault_id || item_count_be32 || version_be16 [|| header_digest(32)
    /// [|| manifest_record_digest(32)]]`. Versions 1/2: 22 or 54 bytes (no record digest);
    /// version 3: always 86 bytes (both digests present).
    pub fn manifest_aad(
        vault_id: &[u8],
        count: u32,
        version: u16,
        digest: Option<&[u8]>,
        record_digest: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut a = vault_id.to_vec();
        a.extend_from_slice(&count.to_be_bytes());
        a.extend_from_slice(&version.to_be_bytes());
        if let Some(d) = digest {
            a.extend_from_slice(d);
        }
        if let Some(d) = record_digest {
            a.extend_from_slice(d);
        }
        a
    }
    /// First format version whose manifest binds every plaintext byte (I-04).
    pub const BINDING_VERSION: u16 = 3;
    /// 2026-11-30, format 4 (01 §4 "What the manifest binds", security review 2026-11-28 M-06): first
    /// version whose manifest entries carry `record_hash`.
    pub const RECORD_HASH_VERSION: u16 = 4;
    /// 01 §4 (v4): `record_hash = SHA-256(nonce || ct)` of an ItemRecord, over the bytes as
    /// stored.
    pub fn record_hash(nonce: &[u8], ct: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        let mut h = sha2::Sha256::new();
        h.update(nonce);
        h.update(ct);
        h.finalize().to_vec()
    }
    /// 01 §4 manifest entry for `version`: v1/v2 `[id, ma]`; v3 `[id, ma(, extras_digest)]`;
    /// v4 `[id, ma, record_hash(, extras_digest)]` (the digest only when the record has
    /// unknown keys).
    pub fn manifest_entry(
        version: u16,
        id: &[u8],
        ma: u64,
        nonce: &[u8],
        ct: &[u8],
        extras: &[(Value, Value)],
    ) -> Value {
        let mut e = vec![Value::Bytes(id.to_vec()), i(ma)];
        if version >= RECORD_HASH_VERSION {
            e.push(Value::Bytes(record_hash(nonce, ct)));
        }
        if version >= BINDING_VERSION && !extras.is_empty() {
            e.push(Value::Bytes(extras_digest(extras)));
        }
        Value::Array(e)
    }
    /// 01 §4 header_digest, version-dependent:
    /// - v3+: SHA-256 of the whole canonical header map (always present);
    /// - v1/v2 (v1.1 rule): SHA-256 of canonical { kdf, slots, slots_modified_at,
    ///   slots_device_id? }, only when `slots_modified_at` is present.
    pub fn header_digest(version: u16, header: &Value) -> Option<Vec<u8>> {
        use sha2::Digest;
        if version >= BINDING_VERSION {
            return Some(sha2::Sha256::digest(enc(&canon(header.clone()))).to_vec());
        }
        let sma = get(header, "slots_modified_at")?.clone();
        let mut entries = vec![
            (
                Value::Text("kdf".into()),
                get(header, "kdf").unwrap().clone(),
            ),
            (
                Value::Text("slots".into()),
                get(header, "slots").unwrap().clone(),
            ),
            (Value::Text("slots_modified_at".into()), sma),
        ];
        if let Some(d) = get(header, "slots_device_id") {
            entries.push((Value::Text("slots_device_id".into()), d.clone()));
        }
        entries.sort_by_key(|(k, _)| enc(k));
        Some(sha2::Sha256::digest(enc(&Value::Map(entries))).to_vec())
    }
    /// 01 §4 (v3): SHA-256 of the canonical CBOR map of a record's unknown keys (`0xa0` when
    /// there are none).
    pub fn extras_digest(extras: &[(Value, Value)]) -> Vec<u8> {
        use sha2::Digest;
        sha2::Sha256::digest(enc(&canon(Value::Map(extras.to_vec())))).to_vec()
    }
    /// Keys of 01 §4 records the spec names; everything else is an unknown (extra) key.
    pub const ITEM_RECORD_KEYS: [&str; 5] = ["t", "id", "modified_at", "nonce", "ct"];
    pub const MANIFEST_RECORD_KEYS: [&str; 3] = ["t", "nonce", "ct"];
    /// The unknown keys of a record map (keys not in `known`).
    pub fn record_extras(rec: &Value, known: &[&str]) -> Vec<(Value, Value)> {
        match rec {
            Value::Map(e) => e
                .iter()
                .filter(|(k, _)| !k.as_text().is_some_and(|k| known.contains(&k)))
                .cloned()
                .collect(),
            _ => vec![],
        }
    }

    pub struct Opened {
        pub vault_key: Vec<u8>,
        pub item_key: [u8; 32],
        pub manifest_key: [u8; 32],
        pub vault_id: Vec<u8>,
        pub items: Vec<(Vec<u8>, u64, Value)>, // id, modified_at, plaintext map
        pub manifest: Value,
    }

    /// Opens a file with a password using only the spec. Panics with a message naming the
    /// spec step that failed.
    pub fn open_file(bytes: &[u8], password: &str) -> Opened {
        try_open_file(bytes, password).unwrap_or_else(|e| panic!("{e}"))
    }

    /// Item record failing the v3 extras binding, or another spec step failure.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum OpenError {
        /// A spec step failed (message names it); maps to WrongPassword / Tampered(Manifest).
        Step(&'static str),
        /// v3: the item record's unknown keys do not match its manifest entry digest.
        ItemExtras(Vec<u8>),
        /// 2026-11-30, format 4 (01 §4 "What the manifest binds"): the record's `SHA-256(nonce || ct)`
        /// differs from its entry's `record_hash`; maps to `Tampered(Manifest)`.
        RecordHash(Vec<u8>),
    }
    impl std::fmt::Display for OpenError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                OpenError::Step(s) => f.write_str(s),
                OpenError::ItemExtras(id) => {
                    write!(
                        f,
                        "01 §4 (v3): item record {id:02x?} extras digest mismatch"
                    )
                }
                OpenError::RecordHash(id) => {
                    write!(f, "01 §4 (v4): item record {id:02x?} record_hash mismatch")
                }
            }
        }
    }

    /// Like [`open_file`] but reports the failing step instead of panicking.
    pub fn try_open_file(bytes: &[u8], password: &str) -> Result<Opened, OpenError> {
        let raw = split(bytes);
        let h = &raw.header;
        let vault_id = bytes_of(get(h, "vault_id").unwrap());
        let kdf = get(h, "kdf").unwrap();
        assert_eq!(get(kdf, "alg").unwrap().as_text(), Some("argon2id"));
        let kek = kek_password(
            password,
            &bytes_of(get(kdf, "salt").unwrap()),
            u64_of(get(kdf, "m_cost").unwrap()) as u32,
            u64_of(get(kdf, "t_cost").unwrap()) as u32,
            u64_of(get(kdf, "p_cost").unwrap()) as u32,
        );
        let mut vault_key = None;
        for s in get(h, "slots").unwrap().as_array().unwrap() {
            if get(s, "kind").unwrap().as_text() != Some("password") {
                continue;
            }
            let aad = slot_aad(
                raw.version,
                &vault_id,
                &bytes_of(get(s, "id").unwrap()),
                "password",
            );
            if let Some(k) = open(
                &kek,
                &bytes_of(get(s, "nonce").unwrap()),
                &bytes_of(get(s, "wrapped_key").unwrap()),
                &aad,
            ) {
                vault_key = Some(k);
                break;
            }
        }
        let vault_key = vault_key.ok_or(OpenError::Step(
            "01 §2: no password slot unwrapped with the spec AAD",
        ))?;
        let item_key = hkdf(&vault_key, &vault_id, "vault/item/v1");
        let manifest_key = hkdf(&vault_key, &vault_id, "vault/manifest/v1");
        let mut items = Vec::new();
        let mut extras_of = Vec::new();
        let mut hash_of = Vec::new();
        let n = raw.body.len();
        for r in &raw.body[..n - 1] {
            assert_eq!(get(r, "t").unwrap().as_text(), Some("item"));
            let id = bytes_of(get(r, "id").unwrap());
            let ma = u64_of(get(r, "modified_at").unwrap());
            let aad = item_aad(&vault_id, &id, ma, raw.version);
            let pt = open(
                &item_key,
                &bytes_of(get(r, "nonce").unwrap()),
                &bytes_of(get(r, "ct").unwrap()),
                &aad,
            )
            .ok_or(OpenError::Step(
                "01 §4: item did not open with the spec AAD and HKDF item key",
            ))?;
            extras_of.push((id.clone(), record_extras(r, &ITEM_RECORD_KEYS)));
            hash_of.push((
                id.clone(),
                record_hash(
                    &bytes_of(get(r, "nonce").unwrap()),
                    &bytes_of(get(r, "ct").unwrap()),
                ),
            ));
            items.push((id, ma, ciborium::from_reader(&pt[..]).unwrap()));
        }
        let m = &raw.body[n - 1];
        assert_eq!(
            get(m, "t").unwrap().as_text(),
            Some("manifest"),
            "01 §4 manifest last"
        );
        let digest = header_digest(raw.version, h);
        let record_digest = (raw.version >= BINDING_VERSION)
            .then(|| extras_digest(&record_extras(m, &MANIFEST_RECORD_KEYS)));
        let aad = manifest_aad(
            &vault_id,
            (n - 1) as u32,
            raw.version,
            digest.as_deref(),
            record_digest.as_deref(),
        );
        let pt = open(
            &manifest_key,
            &bytes_of(get(m, "nonce").unwrap()),
            &bytes_of(get(m, "ct").unwrap()),
            &aad,
        )
        .ok_or(OpenError::Step(
            "01 §4: manifest did not open with the spec AAD",
        ))?;
        let manifest: Value = ciborium::from_reader(&pt[..]).unwrap();
        // 01 §4 entries: [id, modified_at]; v3 [id, modified_at(, extras_digest(32))];
        // 2026-11-30, format 4 (01 §4 "What the manifest binds"): v4 [id, modified_at, record_hash(32)(,
        // extras_digest(32))]; any other shape for the version is Malformed.
        let entries = manifest.as_array().expect("01 §4 manifest is an array");
        // (id, modified_at, record_hash, extras_digest)
        type Entry = (Vec<u8>, u64, Option<Vec<u8>>, Option<Vec<u8>>);
        let mut parsed: Vec<Entry> = vec![];
        for e in entries {
            let e = e.as_array().expect("01 §4 manifest entry is an array");
            if e.len() < 2 {
                return Err(OpenError::Step(
                    "01 §4: manifest entry shape for its version",
                ));
            }
            let id = bytes_of(&e[0]);
            let ma = u64_of(&e[1]);
            let d32 = |v: &Value| -> Result<Vec<u8>, OpenError> {
                let d = v
                    .as_bytes()
                    .cloned()
                    .ok_or(OpenError::Step("01 §4: manifest entry digest not bytes"))?;
                if d.len() != 32 {
                    return Err(OpenError::Step("01 §4: manifest entry digest not 32 bytes"));
                }
                Ok(d)
            };
            let (hash, listed) = match (raw.version, e.len()) {
                (v, 2) if v < RECORD_HASH_VERSION => (None, None),
                (v, 3) if v == BINDING_VERSION => (None, Some(d32(&e[2])?)),
                (v, 3) if v >= RECORD_HASH_VERSION => (Some(d32(&e[2])?), None),
                (v, 4) if v >= RECORD_HASH_VERSION => (Some(d32(&e[2])?), Some(d32(&e[3])?)),
                (v, 3) if v < BINDING_VERSION => {
                    return Err(OpenError::Step(
                        "01 §4: manifest entry digest below version 3",
                    ));
                }
                _ => {
                    return Err(OpenError::Step(
                        "01 §4: manifest entry shape for its version",
                    ));
                }
            };
            parsed.push((id, ma, hash, listed));
        }
        // 01 §4: the decrypted manifest must match the (id, modified_at) pairs exactly.
        let mut want: Vec<(Vec<u8>, u64)> = parsed
            .iter()
            .map(|(id, ma, _, _)| (id.clone(), *ma))
            .collect();
        let mut have: Vec<(Vec<u8>, u64)> =
            items.iter().map(|(id, ma, _)| (id.clone(), *ma)).collect();
        want.sort();
        have.sort();
        if want != have {
            return Err(OpenError::Step(
                "01 §4: manifest (id, modified_at) pairs differ from the records",
            ));
        }
        // v4: after the pair check, a record whose bytes differ from its entry's hash is
        // Tampered(Manifest). (Checked before the v3 extras rule; the spec orders neither.)
        if raw.version >= RECORD_HASH_VERSION {
            let mut sorted = parsed.clone();
            sorted.sort_by(|a, b| a.0.cmp(&b.0));
            for (id, _, hash, _) in &sorted {
                let actual = hash_of.iter().find(|(i, _)| i == id).map(|(_, h)| h);
                if actual != hash.as_ref() {
                    return Err(OpenError::RecordHash(id.clone()));
                }
            }
        }
        if raw.version >= BINDING_VERSION {
            for (id, _, _, listed) in &parsed {
                let actual = extras_of
                    .iter()
                    .find(|(i, _)| i == id)
                    .filter(|(_, x)| !x.is_empty())
                    .map(|(_, x)| extras_digest(x));
                if actual != *listed {
                    return Err(OpenError::ItemExtras(id.clone()));
                }
            }
        }
        Ok(Opened {
            vault_key,
            item_key,
            manifest_key,
            vault_id,
            items,
            manifest,
        })
    }
}

// ---------------------------------------------------------------------------
// Item snapshots for equality across devices (Item has no PartialEq by spec).
// ---------------------------------------------------------------------------
use secrecy::ExposeSecret;
pub fn snap_item(i: &vault_core::Item) -> String {
    // 2026-10-31: field identity is `id` (01 §4); the snapshot includes ids, removed_fields,
    // created_at, icon and history field_id so equality covers the new merge state.
    let mut fields: Vec<String> = i
        .fields
        .iter()
        .map(|f| {
            format!(
                "{}|{}|{:?}|{:?}|{}|{}|{:?}",
                f.id,
                f.name,
                f.kind,
                f.kind_raw,
                f.value.expose_secret(),
                f.modified_at,
                f.section
            )
        })
        .collect();
    fields.sort();
    let order: Vec<String> = i.fields.iter().map(|f| f.id.to_string()).collect();
    let hist: Vec<String> = i
        .history
        .iter()
        .map(|h| {
            format!(
                "{}@{}#{:?}",
                h.value.expose_secret(),
                h.replaced_at,
                h.field_id
            )
        })
        .collect();
    let mut rf: Vec<String> = i
        .removed_fields
        .iter()
        .map(|t| format!("{}@{}", t.id, t.removed_at))
        .collect();
    rf.sort();
    let mut tags = i.tags.clone();
    tags.sort();
    let icon = i
        .icon
        .as_ref()
        .map(|c| format!("{}:{}:{:?}", c.kind, c.value, c.color));
    format!(
        "{}|{}|{:?}|{}|{:?}|{:?}|{:?}|rf={:?}|ca={:?}|icon={:?}|ma={}|order={}",
        i.id,
        i.title,
        i.deleted_at,
        i.favorite,
        tags,
        fields,
        hist,
        rf,
        i.created_at,
        icon,
        i.modified_at,
        order.len()
    )
}
pub fn snap_vault(v: &vault_core::UnlockedVault) -> Vec<String> {
    let mut s: Vec<String> = v.items_including_deleted().map(snap_item).collect();
    s.sort();
    s
}
/// Content-only snapshot: ignores timestamps (used where only convergence of values matters).
pub fn snap_content(v: &vault_core::UnlockedVault) -> Vec<String> {
    let mut s: Vec<String> = v
        .items_including_deleted()
        .map(|i| {
            let mut f: Vec<String> = i
                .fields
                .iter()
                .map(|f| format!("{}={}", f.name, f.value.expose_secret()))
                .collect();
            f.sort();
            format!(
                "{}|{}|del={}|{:?}",
                i.id,
                i.title,
                i.deleted_at.is_some(),
                f
            )
        })
        .collect();
    s.sort();
    s
}

/// Runs a harness binary with a wall-clock limit (seconds) and a memory limit (ulimit -v is not
/// enforced on macOS, so we watch RSS by polling `ps`). Returns (stdout, status description).
pub fn run_child(bin: &str, args: &[&str], secs: u64, max_rss_mb: u64) -> (String, String) {
    use std::process::{Command, Stdio};
    let exe = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(if cfg!(debug_assertions) {
            "target/debug"
        } else {
            "target/release"
        })
        .join(bin);
    let mut c = Command::new(&exe)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let start = std::time::Instant::now();
    let mut peak = 0u64;
    loop {
        if let Some(st) = c.try_wait().unwrap() {
            let mut out = String::new();
            use std::io::Read;
            c.stdout.take().unwrap().read_to_string(&mut out).unwrap();
            let mut err = String::new();
            c.stderr.take().unwrap().read_to_string(&mut err).unwrap();
            let status = if st.success() {
                format!("exit0 peak={peak}MB")
            } else {
                format!(
                    "FAIL {st} peak={peak}MB stderr={}",
                    err.lines().take(3).collect::<Vec<_>>().join(" / ")
                )
            };
            return (out.trim().to_string(), status);
        }
        let ps = Command::new("ps")
            .args(["-o", "rss=", "-p", &c.id().to_string()])
            .output()
            .unwrap();
        let rss: u64 = String::from_utf8_lossy(&ps.stdout)
            .trim()
            .parse()
            .unwrap_or(0);
        peak = peak.max(rss / 1024);
        if peak > max_rss_mb {
            let _ = c.kill();
            let _ = c.wait();
            return (
                String::new(),
                format!("KILLED rss {peak}MB > {max_rss_mb}MB"),
            );
        }
        if start.elapsed().as_secs() > secs {
            let _ = c.kill();
            let _ = c.wait();
            return (String::new(), format!("KILLED timeout {secs}s"));
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

// ---------------------------------------------------------------------------
// vault-sync helpers
// ---------------------------------------------------------------------------
pub mod dev {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::{Duration, Instant};
    pub use vault_sync::{SyncEvent, SyncedVault};

    pub const PW: &str = "sync check password";

    pub fn hooks() -> Arc<dyn vault_sync::CloudHooks> {
        Arc::new(vault_sync::NoopHooks)
    }
    pub struct Dev {
        pub s: SyncedVault,
        pub rx: crossbeam_channel::Receiver<SyncEvent>,
        pub seen: Vec<String>,
        pub dev: uuid::Uuid,
    }
    impl Dev {
        pub fn create(path: &Path) -> Dev {
            let dev = uuid::Uuid::new_v4();
            let s = SyncedVault::create(
                path,
                &pw(PW),
                vault_core::KdfParams::for_tests(),
                dev,
                hooks(),
            )
            .unwrap();
            let rx = s.subscribe();
            let mut d = Dev {
                s,
                rx,
                seen: vec![],
                dev,
            };
            d.isolate_backups(path);
            d
        }
        /// Gives this "Mac" a backups root next to the package (inside the test's temp dir,
        /// never the user's real folders): see [`backups_root`].
        fn isolate_backups(&mut self, pkg: &Path) {
            self.s.set_backups_dir(Some(backups_root(pkg)));
        }
        /// The vault id as the folder name used under the backups root.
        pub fn dev_vault_id(&self) -> String {
            self.s
                .backups_vault_dir()
                .unwrap()
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        }
        /// This vault's local backups folder (`<root>/<vault id>`), created 0700 if missing so a
        /// check can plant files in it.
        pub fn bk(&self) -> PathBuf {
            let d = self.s.backups_vault_dir().expect("harness sets a root");
            mkdir_700(&d);
            d
        }
        pub fn open(path: &Path) -> Dev {
            let dev = uuid::Uuid::new_v4();
            let s = SyncedVault::open(path, dev, hooks()).unwrap();
            let rx = s.subscribe();
            let mut d = Dev {
                s,
                rx,
                seen: vec![],
                dev,
            };
            d.isolate_backups(path);
            d.s.unlock(&pw(PW)).unwrap();
            d
        }
        pub fn v(&self) -> &vault_core::UnlockedVault {
            self.s.vault().unwrap()
        }
        pub fn drain(&mut self) {
            self.s.poll();
            while let Ok(e) = self.rx.try_recv() {
                self.seen.push(format!("{e:?}"));
            }
        }
        /// Polls until `pred(events so far)` or timeout.
        pub fn wait_for(&mut self, secs: u64, pred: impl Fn(&[String]) -> bool) -> bool {
            let t = Instant::now();
            while t.elapsed() < Duration::from_secs(secs) {
                self.drain();
                if pred(&self.seen) {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            false
        }
        pub fn add_login(&mut self, title: &str, now: u64) -> uuid::Uuid {
            let dev = self.dev;
            let t = title.to_string();
            self.s
                .edit(move |v| {
                    let mut it = vault_core::Item::new(t, dev, now);
                    it.fields.push(vault_core::Field::new(
                        "username",
                        vault_core::FieldKind::Text,
                        pw("u"),
                        now,
                    ));
                    it.fields.push(vault_core::Field::new(
                        "password",
                        vault_core::FieldKind::Password,
                        pw("p"),
                        now,
                    ));
                    v.insert(it, now)
                })
                .unwrap()
        }
    }
    /// 2026-11-29 (03 §4 retention holder rule, security review 2026-11-28 L-30): a snapshot
    /// displaces another only if it authenticates, is not newer than its own file name plus one
    /// day, and is not older than the snapshot it displaces. A vault "created in the past"
    /// (header and slot stamps at `created_secs`) with one item, whose files are written at
    /// increasing times, gives genuine snapshots that are plausible under past names (the
    /// approach of `crates/vault-sync/tests/review_1128.rs`).
    pub struct Past {
        pub v: vault_core::UnlockedVault,
        pub item: uuid::Uuid,
    }
    impl Past {
        pub fn new(created_secs: u64) -> Past {
            let dev = uuid::Uuid::new_v4();
            let mut v = vault_core::UnlockedVault::create_with_created_at(
                &pw(PW),
                vault_core::KdfParams::for_tests(),
                dev,
                created_secs,
            );
            let at = created_secs * 1000;
            let item = v.insert(vault_core::Item::new("x", dev, at), at);
            Past { v, item }
        }
        /// Edits the item at unix second `secs` (call with increasing times) and returns the
        /// sealed file: its newest item stamp is `secs` (or 1 ms past the previous edit), its
        /// slots stamp is the creation time, one record.
        pub fn at(&mut self, secs: u64) -> Vec<u8> {
            let ms = secs * 1000;
            self.v
                .update(self.item, ms, |it| it.title = format!("x{ms}"))
                .unwrap();
            self.v.serialize()
        }
        /// Adds an item at unix second `secs` (one more record) and returns the sealed file.
        pub fn add_at(&mut self, title: &str, secs: u64) -> Vec<u8> {
            let ms = secs * 1000;
            let dev = self.v.device_id();
            self.v.insert(vault_core::Item::new(title, dev, ms), ms);
            self.v.serialize()
        }
        /// The current state, sealed again (same stamps, fresh nonces).
        pub fn file(&self) -> Vec<u8> {
            self.v.serialize()
        }
        /// Writes the current state as `pkg/vault.bin` (package 0700) and opens it unlocked.
        pub fn install(&self, pkg: &Path) -> Dev {
            use std::os::unix::fs::PermissionsExt;
            std::fs::create_dir_all(pkg).unwrap();
            std::fs::set_permissions(pkg, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::write(primary(pkg), self.v.serialize()).unwrap();
            Dev::open(pkg)
        }
    }
    /// Unix seconds now.
    pub fn now_secs() -> u64 {
        now_ms() / 1000
    }
    pub fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }
    pub fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }
    pub fn ls(p: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(p)
            .map(|r| {
                r.filter_map(|e| e.ok())
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| !n.starts_with(".backups-root-"))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        v
    }
    pub fn copy_dir(from: &Path, to: &Path) {
        let st = std::process::Command::new("cp")
            .arg("-R")
            .arg(from)
            .arg(to)
            .status()
            .unwrap();
        assert!(st.success());
    }
    /// The test's backups root for the package at `pkg`: `<pkg parent>/.backups-root-<pkg name>`.
    pub fn backups_root(pkg: &Path) -> PathBuf {
        use std::hash::{Hash, Hasher};
        let name = pkg.file_name().unwrap().to_string_lossy().into_owned();
        // short and unique: a package name may be near the 255-byte limit itself
        let mut h = std::collections::hash_map::DefaultHasher::new();
        name.hash(&mut h);
        let short: String = name.chars().take(24).collect();
        pkg.parent()
            .unwrap_or(Path::new("."))
            .join(format!(".backups-root-{short}-{:016x}", h.finish()))
    }
    fn mkdir_700(d: &Path) {
        use std::os::unix::fs::PermissionsExt;
        let root = d.parent().unwrap();
        for x in [root, d] {
            if !x.exists() {
                std::fs::create_dir_all(x).unwrap();
                std::fs::set_permissions(x, std::fs::Permissions::from_mode(0o700)).unwrap();
            }
        }
    }
    /// The local backups folder `<root>/<vault id>` the harness gave the vault at `pkg`, created
    /// 0700 if missing. The id is read from `pkg/vault.bin`'s header, or (when that is not a
    /// vault) taken from the one folder already in the root.
    pub fn bk(pkg: &Path) -> PathBuf {
        let root = backups_root(pkg);
        let id = std::fs::read(primary(pkg))
            .ok()
            .and_then(|b| vault_core::LockedVault::parse(&b).ok())
            .map(|l| l.vault_id().to_string())
            .or_else(|| ls(&root).into_iter().next())
            .expect("no vault id for the backups folder");
        let d = root.join(id);
        mkdir_700(&d);
        d
    }
    /// The local backups folder without creating it (the id as in [`bk`]).
    pub fn bk_peek(pkg: &Path) -> PathBuf {
        let root = backups_root(pkg);
        let id = std::fs::read(primary(pkg))
            .ok()
            .and_then(|b| vault_core::LockedVault::parse(&b).ok())
            .map(|l| l.vault_id().to_string())
            .or_else(|| ls(&root).into_iter().next())
            .unwrap_or_default();
        root.join(id)
    }
    pub fn primary(pkg: &Path) -> PathBuf {
        pkg.join("vault.bin")
    }
    pub fn read_vault(pkg: &Path) -> vault_core::UnlockedVault {
        let b = std::fs::read(primary(pkg)).unwrap();
        vault_core::LockedVault::parse(&b)
            .unwrap()
            .unlock(&pw(PW))
            .unwrap()
    }
}

// ---------------------------------------------------------------------------
// 2026-10-31 additions: hand-built files (independent writer), UUIDv5, fixtures.
// ---------------------------------------------------------------------------
pub fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../crates/vault-core/tests/fixtures")
}
pub fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(fixtures_dir().join(name)).unwrap_or_else(|_| panic!("fixture {name} committed"))
}
/// Password of every committed fixture (01 §8).
pub const FIXTURE_PW: &str = "correct horse battery staple";

/// 2026-12-23 (removal of formats 1 to 4, package 4g): the committed format 5 fixtures named in
/// 01 §9 "Fixtures", all under [`FIXTURE_PW`]. A check of a rule format 5
/// inherits from an older version runs on these (or on a vault created at 5), so that it keeps
/// its independent check when the older fixtures are deleted.
pub const V5_FIXTURES: [&str; 17] = [
    "v5-basic.vault",
    "v5-history.vault",
    "v5-meta.vault",
    "v5-from-v1-basic.vault",
    "v5-from-v1-attach.vault",
    "v5-from-v1-icon.vault",
    "v5-from-v2-trash-legacy.vault",
    "v5-from-v2-field-icon.vault",
    "v5-from-v3-meta.vault",
    "v5-from-v4-basic.vault",
    "v5-from-v4-epoch.vault",
    "v5-from-v4-meta.vault",
    "v5-twin-base.vault",
    "v5-twin-a.vault",
    "v5-twin-b.vault",
    "v5-rich.vault",
    "v5-fleet.vault",
];

/// 01 §4 a version 5 field: [`field_v`] with an explicit `id` and a random value id `rev`
/// ("required in version 5: ... random v4 for a value written at 5"). Canonical.
pub fn field5(id: [u8; 16], name: &str, kind: &str, value: &str, ma: u64) -> Value {
    let mut f = field_v(Some(id), name, kind, value, ma);
    set(
        &mut f,
        "rev",
        Value::Bytes(uuid::Uuid::new_v4().as_bytes().to_vec()),
    );
    canon(f)
}

/// 01 §4 a version 5 HistoryEntry: `value`, `replaced_at`, optional `field_id` and a random `rev`
/// ("required in version 5: the id of the value it preserves").
pub fn hentry5(value: &str, replaced_at: u64, field_id: Option<[u8; 16]>) -> Value {
    let mut e = vec![("value", t(value)), ("replaced_at", i(replaced_at))];
    if let Some(f) = field_id {
        e.push(("field_id", Value::Bytes(f.to_vec())));
    }
    e.push((
        "rev",
        Value::Bytes(uuid::Uuid::new_v4().as_bytes().to_vec()),
    ));
    canon(map(e))
}

/// RFC 8949 §4.2.1 canonical form: map keys sorted by encoded bytes, recursively.
pub fn canon(v: Value) -> Value {
    match v {
        Value::Map(e) => {
            let mut e: Vec<(Value, Value)> =
                e.into_iter().map(|(k, v)| (canon(k), canon(v))).collect();
            e.sort_by_key(|(k, _)| enc(k));
            Value::Map(e)
        }
        Value::Array(a) => Value::Array(a.into_iter().map(canon).collect()),
        o => o,
    }
}
pub fn t(s: &str) -> Value {
    Value::Text(s.into())
}
pub fn i(n: u64) -> Value {
    Value::Integer(n.into())
}
pub fn map(e: Vec<(&str, Value)>) -> Value {
    Value::Map(e.into_iter().map(|(k, v)| (t(k), v)).collect())
}

/// UUIDv5 (RFC 4122 §4.3) computed directly with SHA-1, independent of the `uuid` crate's v5.
pub fn uuid5(ns: &[u8; 16], name: &[u8]) -> [u8; 16] {
    use sha1::Digest;
    let mut h = sha1::Sha1::new();
    h.update(ns);
    h.update(name);
    let d = h.finalize();
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    b
}
/// A field map as 01 §4 describes it. `id: None` omits the key (version 1 shape).
pub fn field_v(id: Option<[u8; 16]>, name: &str, kind: &str, value: &str, ma: u64) -> Value {
    let mut e = vec![
        ("name", t(name)),
        ("kind", t(kind)),
        ("value", t(value)),
        ("modified_at", i(ma)),
        ("section", Value::Null),
    ];
    if let Some(id) = id {
        e.push(("id", Value::Bytes(id.to_vec())));
    }
    map(e)
}
/// A minimal ItemPlain map (01 §4).
pub fn item_plain(title: &str, device: [u8; 16], fields: Vec<Value>) -> Value {
    map(vec![
        ("title", t(title)),
        ("deleted_at", Value::Null),
        ("device_id", Value::Bytes(device.to_vec())),
        ("favorite", Value::Bool(false)),
        ("tags", Value::Array(vec![])),
        ("fields", Value::Array(fields)),
        ("attachments", Value::Array(vec![])),
        ("history", Value::Array(vec![])),
    ])
}

/// Independent writer: seals items and the manifest with the spec AADs under `vault_key`, for the
/// given header (kept byte-for-byte; the version-dependent header digest is recomputed from it).
pub fn build_file(
    version: u16,
    header: &Value,
    vault_key: &[u8],
    items: &[([u8; 16], u64, Value)],
) -> Vec<u8> {
    use rand::RngCore;
    let vault_id = bytes_of(get(header, "vault_id").unwrap());
    let item_key = indep::hkdf(vault_key, &vault_id, "vault/item/v1");
    let manifest_key = indep::hkdf(vault_key, &vault_id, "vault/manifest/v1");
    let mut body = vec![];
    let mut pairs: Vec<([u8; 16], Value)> = vec![];
    for (id, ma, pt) in items {
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = indep::seal(
            &item_key,
            &nonce,
            &enc(&canon(pt.clone())),
            &indep::item_aad(&vault_id, id, *ma, version),
        );
        let entry = indep::manifest_entry(version, id, *ma, &nonce, &ct, &[]);
        body.push(canon(map(vec![
            ("t", t("item")),
            ("id", Value::Bytes(id.to_vec())),
            ("modified_at", i(*ma)),
            ("nonce", Value::Bytes(nonce.to_vec())),
            ("ct", Value::Bytes(ct)),
        ])));
        pairs.push((*id, entry));
    }
    pairs.sort_by_key(|a| a.0);
    let man = Value::Array(pairs.into_iter().map(|(_, e)| e).collect());
    // Records written here carry no unknown keys: no entry digests, and (v3) the manifest
    // record digest is that of the empty map.
    let digest = indep::header_digest(version, header);
    let record_digest = (version >= indep::BINDING_VERSION).then(|| indep::extras_digest(&[]));
    let mut nonce = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ct = indep::seal(
        &manifest_key,
        &nonce,
        &enc(&man),
        &indep::manifest_aad(
            &vault_id,
            items.len() as u32,
            version,
            digest.as_deref(),
            record_digest.as_deref(),
        ),
    );
    body.push(canon(map(vec![
        ("t", t("manifest")),
        ("nonce", Value::Bytes(nonce.to_vec())),
        ("ct", Value::Bytes(ct)),
    ])));
    join(version, header, &body)
}

/// Starting points for hand-built files: (version, header, vault_key) of an empty file.
/// A fresh core-made vault (stamped, at `FORMAT_VERSION`; a fresh header carries no
/// `key_epoch`, 01 §2). Until 2026-12-23 its password slots were re-wrapped under the slot
/// AAD of an older `version` when one was asked for.
/// 2026-12-23 (removal of formats 1 to 4, package 5c): the version 1 base (`v1-empty.vault`)
/// removed. 2026-12-23: the re-wrap below 5 removed with `bounds_1130` pb06's part at 4 (now
/// `pb06_at_5_try_add_fills_the_last_of_256_slots`); only the version core creates is
/// served, so a call for another version is a mistake in the check.
pub fn empty_base(version: u16) -> (u16, Value, Vec<u8>) {
    let b = vault_core::UnlockedVault::create(
        &pw(FIXTURE_PW),
        vault_core::KdfParams::for_tests(),
        uuid::Uuid::new_v4(),
    )
    .serialize();
    let raw = split(&b);
    let o = indep::open_file(&b, FIXTURE_PW);
    assert_eq!(
        raw.version, version,
        "empty_base({version}) from a version {} vault",
        raw.version
    );
    (version, raw.header, o.vault_key)
}

pub fn version_of(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[4], bytes[5]])
}

// ---------------------------------------------------------------------------
// 2026-11-27 additions: independent v1/v2/v3 writer with record-level unknown keys, slot
// re-wrapping to another version, and a fast record decryptor (vault key known).
// ---------------------------------------------------------------------------
pub mod w1127 {
    use super::*;
    use rand::RngCore;

    #[derive(Clone, Debug)]
    pub struct Rec {
        pub id: Vec<u8>,
        pub ma: u64,
        pub plain: Value,
        pub extras: Vec<(Value, Value)>,
    }

    /// 01 §4 writer: items sealed with the item AAD; manifest entries `[id, ma]` or (v3, record
    /// has unknown keys) `[id, ma, extras_digest]`; manifest AAD with the version-dependent header
    /// digest and (v3) the manifest record's own extras digest.
    pub fn seal_file(
        version: u16,
        header: &Value,
        vault_key: &[u8],
        recs: &[Rec],
        manifest_extras: &[(Value, Value)],
    ) -> Vec<u8> {
        let vault_id = bytes_of(get(header, "vault_id").unwrap());
        let item_key = indep::hkdf(vault_key, &vault_id, "vault/item/v1");
        let manifest_key = indep::hkdf(vault_key, &vault_id, "vault/manifest/v1");
        let mut body = vec![];
        let mut entries: Vec<(Vec<u8>, Value)> = vec![];
        for r in recs {
            let mut nonce = [0u8; 24];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            let ct = indep::seal(
                &item_key,
                &nonce,
                &enc(&canon(r.plain.clone())),
                &indep::item_aad(&vault_id, &r.id, r.ma, version),
            );
            entries.push((
                r.id.clone(),
                indep::manifest_entry(version, &r.id, r.ma, &nonce, &ct, &r.extras),
            ));
            let mut m = vec![
                (t("t"), t("item")),
                (t("id"), Value::Bytes(r.id.clone())),
                (t("modified_at"), i(r.ma)),
                (t("nonce"), Value::Bytes(nonce.to_vec())),
                (t("ct"), Value::Bytes(ct)),
            ];
            m.extend(r.extras.iter().cloned());
            body.push(canon(Value::Map(m)));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let man = Value::Array(entries.into_iter().map(|(_, e)| e).collect());
        let digest = indep::header_digest(version, header);
        let rd = (version >= 3).then(|| indep::extras_digest(manifest_extras));
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = indep::seal(
            &manifest_key,
            &nonce,
            &enc(&man),
            &indep::manifest_aad(
                &vault_id,
                recs.len() as u32,
                version,
                digest.as_deref(),
                rd.as_deref(),
            ),
        );
        let mut m = vec![
            (t("t"), t("manifest")),
            (t("nonce"), Value::Bytes(nonce.to_vec())),
            (t("ct"), Value::Bytes(ct)),
        ];
        m.extend(manifest_extras.iter().cloned());
        body.push(canon(Value::Map(m)));
        join(version, &canon(header.clone()), &body)
    }

    /// Re-wraps every `password` slot of `header` under the slot AAD of `version` (01 §2).
    pub fn rewrap_password_slots(
        header: &mut Value,
        vault_key: &[u8],
        version: u16,
        password: &str,
    ) {
        let vault_id = bytes_of(get(header, "vault_id").unwrap());
        let kdf = get(header, "kdf").unwrap().clone();
        let kek = indep::kek_password(
            password,
            &bytes_of(get(&kdf, "salt").unwrap()),
            u64_of(get(&kdf, "m_cost").unwrap()) as u32,
            u64_of(get(&kdf, "t_cost").unwrap()) as u32,
            u64_of(get(&kdf, "p_cost").unwrap()) as u32,
        );
        if let Some(Value::Array(slots)) = get_mut(header, "slots") {
            for s in slots.iter_mut() {
                if get(s, "kind").unwrap().as_text() != Some("password") {
                    continue;
                }
                let sid = bytes_of(get(s, "id").unwrap());
                let mut nonce = [0u8; 24];
                rand::rngs::OsRng.fill_bytes(&mut nonce);
                let wk = indep::seal(
                    &kek,
                    &nonce,
                    vault_key,
                    &indep::slot_aad(version, &vault_id, &sid, "password"),
                );
                set(s, "nonce", Value::Bytes(nonce.to_vec()));
                set(s, "wrapped_key", Value::Bytes(wk));
            }
        }
    }

    /// Decrypts every item record of `bytes` with a known vault key (no Argon2): id → (ma, canonical
    /// ItemPlain bytes, ItemPlain).
    pub fn records(
        bytes: &[u8],
        vault_key: &[u8],
    ) -> std::collections::BTreeMap<Vec<u8>, (u64, Vec<u8>, Value)> {
        let raw = split(bytes);
        let vault_id = bytes_of(get(&raw.header, "vault_id").unwrap());
        let item_key = indep::hkdf(vault_key, &vault_id, "vault/item/v1");
        let n = raw.body.len();
        let mut out = std::collections::BTreeMap::new();
        for r in &raw.body[..n - 1] {
            let id = bytes_of(get(r, "id").unwrap());
            let ma = u64_of(get(r, "modified_at").unwrap());
            let pt = indep::open(
                &item_key,
                &bytes_of(get(r, "nonce").unwrap()),
                &bytes_of(get(r, "ct").unwrap()),
                &indep::item_aad(&vault_id, &id, ma, raw.version),
            )
            .expect("record opens with the spec AAD");
            let v: Value = ciborium::from_reader(&pt[..]).unwrap();
            out.insert(id, (ma, enc(&canon(v.clone())), v));
        }
        out
    }
}

// ---------------------------------------------------------------------------
// 2026-11-29 additions (security review 2026-11-28 ledger package): re-seal a file after a
// header edit, keeping every record's unknown keys, so a stamped pre-v3 header (v1.1 digest) or
// a v3 header (whole-header digest) still matches its manifest.
// ---------------------------------------------------------------------------
pub mod w1129 {
    use super::w1127::{Rec, seal_file};
    use super::*;

    /// Opens `bytes` with `password` independently, applies `edit` to the header and re-seals
    /// every record (record and manifest unknown keys kept) under the file's own version.
    pub fn reseal(bytes: &[u8], password: &str, edit: impl FnOnce(&mut Value)) -> Vec<u8> {
        let raw = split(bytes);
        let o = indep::open_file(bytes, password);
        let n = raw.body.len();
        let recs: Vec<Rec> = raw.body[..n - 1]
            .iter()
            .map(|r| {
                let id = bytes_of(get(r, "id").unwrap());
                let (_, ma, plain) = o.items.iter().find(|(i, _, _)| *i == id).unwrap().clone();
                Rec {
                    id,
                    ma,
                    plain,
                    extras: indep::record_extras(r, &indep::ITEM_RECORD_KEYS),
                }
            })
            .collect();
        let mx = indep::record_extras(&raw.body[n - 1], &indep::MANIFEST_RECORD_KEYS);
        let mut h = raw.header.clone();
        edit(&mut h);
        seal_file(raw.version, &canon(h), &o.vault_key, &recs, &mx)
    }

    /// The text keys of a CBOR map, in order.
    pub fn keys(v: &Value) -> Vec<String> {
        match v {
            Value::Map(e) => e
                .iter()
                .map(|(k, _)| k.as_text().unwrap_or("?").to_string())
                .collect(),
            _ => vec![],
        }
    }

    /// Whether any key of the map `v` starts with `x_` (the fixtures' unknown-key spelling).
    pub fn has_x_key(v: &Value) -> bool {
        keys(v).iter().any(|k| k.starts_with("x_"))
    }

    /// An opaque slot of an unknown kind with one unknown entry (01 §2).
    pub fn opaque_slot(id: u8) -> Value {
        Value::Map(vec![
            (Value::Text("id".into()), Value::Bytes(vec![id; 16])),
            (Value::Text("kind".into()), Value::Text("hwkey".into())),
            (
                Value::Text("zz_extra".into()),
                Value::Array(vec![Value::Integer(1.into())]),
            ),
        ])
    }

    /// Inserts `slot` at `pos` in the header's slot list.
    pub fn insert_slot(h: &mut Value, pos: usize, slot: Value) {
        if let Some(Value::Array(s)) = get_mut(h, "slots") {
            s.insert(pos, slot);
        }
    }

    /// Map entry key that `enc_raw` replaces by raw bytes: `raw_entry(n, bytes)` stands for `n`
    /// key/value pairs spelled exactly as `bytes` (non-canonical or hostile CBOR).
    pub const RAW_KEY_PREFIX: &str = "\u{0}raw";
    pub fn raw_entry(pairs: usize, bytes: &[u8]) -> (Value, Value) {
        (
            Value::Text(format!("{RAW_KEY_PREFIX}{pairs}")),
            Value::Bytes(bytes.to_vec()),
        )
    }

    fn head(major: u8, n: u64, out: &mut Vec<u8>) {
        let m = major << 5;
        match n {
            0..=23 => out.push(m | n as u8),
            24..=0xff => out.extend_from_slice(&[m | 24, n as u8]),
            0x100..=0xffff => {
                out.push(m | 25);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            0x1_0000..=0xffff_ffff => {
                out.push(m | 26);
                out.extend_from_slice(&(n as u32).to_be_bytes());
            }
            _ => {
                out.push(m | 27);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
    }

    /// CBOR encoder that writes maps and arrays itself (in the given order, no sorting) and
    /// leaves to ciborium, and expands `raw_entry` placeholders verbatim.
    pub fn enc_raw(v: &Value) -> Vec<u8> {
        let mut out = vec![];
        enc_into(v, &mut out);
        out
    }
    fn enc_into(v: &Value, out: &mut Vec<u8>) {
        match v {
            Value::Array(a) => {
                head(4, a.len() as u64, out);
                for x in a {
                    enc_into(x, out);
                }
            }
            Value::Map(e) => {
                let raw_pairs = |k: &Value| {
                    k.as_text()
                        .and_then(|t| t.strip_prefix(RAW_KEY_PREFIX))
                        .and_then(|n| n.parse::<usize>().ok())
                };
                let n: usize = e.iter().map(|(k, _)| raw_pairs(k).unwrap_or(1)).sum();
                head(5, n as u64, out);
                for (k, val) in e {
                    if raw_pairs(k).is_some() {
                        out.extend_from_slice(&bytes_of(val));
                    } else {
                        enc_into(k, out);
                        enc_into(val, out);
                    }
                }
            }
            Value::Tag(t, inner) => {
                head(6, *t, out);
                enc_into(inner, out);
            }
            leaf => out.extend_from_slice(&enc(leaf)),
        }
    }

    /// 01 §1 file from raw header bytes and raw body record bytes.
    pub fn join_raw(version: u16, header: &[u8], records: &[Vec<u8>]) -> Vec<u8> {
        let mut out = b"RVLT".to_vec();
        out.extend_from_slice(&version.to_be_bytes());
        out.extend_from_slice(&(header.len() as u32).to_be_bytes());
        out.extend_from_slice(header);
        head(4, records.len() as u64, &mut out);
        for r in records {
            out.extend_from_slice(r);
        }
        out
    }

    /// Like `build_file`, but each item's plaintext is given as raw bytes (sealed verbatim) and
    /// the header as a Value (its version-dependent digest from the canonical form).
    pub fn seal_raw_items(
        version: u16,
        header: &Value,
        vault_key: &[u8],
        items: &[([u8; 16], u64, Vec<u8>)],
    ) -> Vec<u8> {
        use rand::RngCore;
        let header = canon(header.clone());
        let vault_id = bytes_of(get(&header, "vault_id").unwrap());
        let item_key = indep::hkdf(vault_key, &vault_id, "vault/item/v1");
        let manifest_key = indep::hkdf(vault_key, &vault_id, "vault/manifest/v1");
        let mut body = vec![];
        let mut pairs: Vec<([u8; 16], Value)> = vec![];
        for (id, ma, pt) in items {
            let mut nonce = [0u8; 24];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            let ct = indep::seal(
                &item_key,
                &nonce,
                pt,
                &indep::item_aad(&vault_id, id, *ma, version),
            );
            let entry = indep::manifest_entry(version, id, *ma, &nonce, &ct, &[]);
            body.push(canon(map(vec![
                ("t", t("item")),
                ("id", Value::Bytes(id.to_vec())),
                ("modified_at", i(*ma)),
                ("nonce", Value::Bytes(nonce.to_vec())),
                ("ct", Value::Bytes(ct)),
            ])));
            pairs.push((*id, entry));
        }
        pairs.sort_by_key(|a| a.0);
        let man = Value::Array(pairs.into_iter().map(|(_, e)| e).collect());
        let digest = indep::header_digest(version, &header);
        let rd = (version >= indep::BINDING_VERSION).then(|| indep::extras_digest(&[]));
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = indep::seal(
            &manifest_key,
            &nonce,
            &enc(&man),
            &indep::manifest_aad(
                &vault_id,
                items.len() as u32,
                version,
                digest.as_deref(),
                rd.as_deref(),
            ),
        );
        body.push(canon(map(vec![
            ("t", t("manifest")),
            ("nonce", Value::Bytes(nonce.to_vec())),
            ("ct", Value::Bytes(ct)),
        ])));
        join(version, &header, &body)
    }
}

// ---------------------------------------------------------------------------
// 2026-11-30 additions (format 4, 01 §4 "What the manifest binds", security review 2026-11-28 M-06): read and
// re-seal a file's manifest under a known vault key, so a check can write any entry shape (or a
// stale hash or digest) under the key; the independent `local_state_tag`.
// ---------------------------------------------------------------------------
pub mod w1130 {
    use super::*;
    use rand::RngCore;

    /// The manifest AAD of `bytes` as the spec defines it for the file's own version (01 §4).
    pub fn manifest_aad_of(raw: &RawFile) -> Vec<u8> {
        let vault_id = bytes_of(get(&raw.header, "vault_id").unwrap());
        let n = raw.body.len();
        let digest = indep::header_digest(raw.version, &raw.header);
        let rd = (raw.version >= indep::BINDING_VERSION).then(|| {
            indep::extras_digest(&indep::record_extras(
                &raw.body[n - 1],
                &indep::MANIFEST_RECORD_KEYS,
            ))
        });
        indep::manifest_aad(
            &vault_id,
            (n - 1) as u32,
            raw.version,
            digest.as_deref(),
            rd.as_deref(),
        )
    }

    /// The decrypted manifest entries of `bytes` (vault key known, no Argon2).
    pub fn entries(bytes: &[u8], vault_key: &[u8]) -> Vec<Value> {
        let raw = split(bytes);
        let vault_id = bytes_of(get(&raw.header, "vault_id").unwrap());
        let mk = indep::hkdf(vault_key, &vault_id, "vault/manifest/v1");
        let m = raw.body.last().unwrap();
        let pt = indep::open(
            &mk,
            &bytes_of(get(m, "nonce").unwrap()),
            &bytes_of(get(m, "ct").unwrap()),
            &manifest_aad_of(&raw),
        )
        .expect("manifest opens with the spec AAD");
        let v: Value = ciborium::from_reader(&pt[..]).unwrap();
        v.as_array().unwrap().clone()
    }

    /// Re-seals the manifest of `bytes` under `vault_key` after `edit` changed its entries
    /// (header, item records and manifest-record keys untouched, so the AAD is the same).
    pub fn edit_manifest(
        bytes: &[u8],
        vault_key: &[u8],
        edit: impl FnOnce(&mut Vec<Value>),
    ) -> Vec<u8> {
        let mut e = entries(bytes, vault_key);
        edit(&mut e);
        let raw = split(bytes);
        let vault_id = bytes_of(get(&raw.header, "vault_id").unwrap());
        let mk = indep::hkdf(vault_key, &vault_id, "vault/manifest/v1");
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ct = indep::seal(&mk, &nonce, &enc(&Value::Array(e)), &manifest_aad_of(&raw));
        let mut body = raw.body.clone();
        let n = body.len();
        set(&mut body[n - 1], "nonce", Value::Bytes(nonce.to_vec()));
        set(&mut body[n - 1], "ct", Value::Bytes(ct));
        let body: Vec<Value> = body.into_iter().map(canon).collect();
        join(raw.version, &raw.header, &body)
    }

    /// 01 §3: `local_state_tag = HKDF-SHA256(ikm=vault_key, salt=vault_id,
    /// info="vault/local-state/v1")`, 32 bytes.
    pub fn local_state_tag(vault_key: &[u8], vault_id: &[u8]) -> [u8; 32] {
        indep::hkdf(vault_key, vault_id, "vault/local-state/v1")
    }
}
