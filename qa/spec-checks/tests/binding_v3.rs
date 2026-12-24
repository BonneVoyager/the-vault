//! Format version 3: every plaintext byte is authenticated (security review 2026-11-26 I-04,
//! 01 §4 / §9). Added 2026-11-27. Each tamper is checked against vault-core and against the
//! independent opener in `src/lib.rs` (`indep::try_open_file`), which implements the v3 AAD
//! and digests from the spec without calling vault-core.
use spec_checks::*;
use uuid::Uuid;
use vault_core::*;

const FPW: &str = FIXTURE_PW;

/// A fresh core-made vault (current version) with one login item; returns (bytes, item id).
fn fresh_with_item() -> (Vec<u8>, Uuid) {
    let dev = Uuid::new_v4();
    let mut v = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), dev);
    let mut it = Item::new("Bank".to_string(), dev, 1_000);
    it.fields.push(Field::new(
        "password",
        FieldKind::Password,
        pw("hunter2"),
        1_000,
    ));
    let id = v.insert(it, 1_000);
    let b = v.serialize();
    // 2026-11-30, format 4 (01 §1, §9 "Formats 1 to 4"; security review 2026-11-28 M-06 / owner
    // decision): new vaults are version 4, which binds the header exactly as 3 does.
    // 2026-12-19, format 5 (01 §1, §9 "Version 5 is the only format"): new vaults are version 5, whose plaintext is bound exactly as at 4.
    assert_eq!(version_of(&b), 5, "01 §9: new vaults are version 5");
    (b, id)
}

/// 2026-11-30, format 4 (01 §4 "What the manifest binds", the binding of 3 kept at 4): each I-04
/// tamper is checked on a fresh (v4) vault and, where the v3 rule still holds, on the committed
/// `v3-basic.vault` (first item record).
/// 2026-12-23 (removal of formats 1 to 4, package 5c): the `v3-basic.vault` row removed.
fn bases() -> Vec<(&'static str, Vec<u8>, Uuid)> {
    let (b4, id4) = fresh_with_item();
    vec![("fresh v4", b4, id4)]
}

fn core_unlock(b: &[u8]) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(b).and_then(|l| l.unlock(&pw(FPW)))
}

/// Re-encodes a file with an edited (canonicalised) header, body untouched.
fn with_header(b: &[u8], f: impl FnOnce(&mut Value)) -> Vec<u8> {
    let raw = split(b);
    let mut h = raw.header.clone();
    f(&mut h);
    join(raw.version, &canon(h), &raw.body)
}

/// Re-encodes a file with an edited (canonicalised) body.
fn with_body(b: &[u8], f: impl FnOnce(&mut Vec<Value>)) -> Vec<u8> {
    let raw = split(b);
    let mut body = raw.body.clone();
    f(&mut body);
    let body: Vec<Value> = body.into_iter().map(canon).collect();
    join(raw.version, &raw.header, &body)
}

fn assert_manifest_tamper(label: &str, b: &[u8]) {
    let r = core_unlock(b);
    assert!(
        matches!(r, Err(VaultError::Tampered(TamperKind::Manifest))),
        "{label}: core gave {:?}, want Tampered(Manifest)",
        r.err()
    );
    let r = indep::try_open_file(b, FPW);
    assert!(
        matches!(r, Err(indep::OpenError::Step(s)) if s.contains("manifest")),
        "{label}: independent opener did not fail the manifest step: {:?}",
        r.err()
    );
}

/// I-04: `created_at` is bound by the v3 header digest.
#[test]
fn bd01_created_at_tamper_is_manifest_tamper() {
    for (label, b, _) in bases() {
        assert!(core_unlock(&b).is_ok(), "{label}");
        indep::open_file(&b, FPW);
        let ca = u64_of(get(&split(&b).header, "created_at").unwrap());
        let f = with_header(&b, |h| set(h, "created_at", i(ca + 1)));
        assert_ne!(f, b);
        assert_manifest_tamper(&format!("{label}: created_at + 1"), &f);
    }
}

/// I-04: an unknown header key (also inside `kdf`) is bound by the v3 header digest.
#[test]
fn bd02_unknown_header_key_injected_is_manifest_tamper() {
    for (label, b, _) in bases() {
        let f = with_header(&b, |h| set(h, "x_injected", t("evil")));
        assert_manifest_tamper(&format!("{label}: header extra"), &f);
        let f = with_header(&b, |h| {
            set(get_mut(h, "kdf").unwrap(), "x_injected", i(1));
        });
        assert_manifest_tamper(&format!("{label}: kdf extra"), &f);
    }
}

/// I-04: an unknown item-record key names the record: Tampered(Item(id)).
#[test]
fn bd03_unknown_item_record_key_injected_is_item_tamper() {
    for (label, b, id) in bases() {
        let f = with_body(&b, |body| set(&mut body[0], "x_injected", t("evil")));
        let r = core_unlock(&f);
        assert!(
            matches!(r, Err(VaultError::Tampered(TamperKind::Item(x))) if x == id),
            "{label}: core gave {:?}, want Tampered(Item({id}))",
            r.err()
        );
        let r = indep::try_open_file(&f, FPW);
        assert_eq!(
            r.err(),
            Some(indep::OpenError::ItemExtras(id.as_bytes().to_vec())),
            "{label}: independent opener"
        );
    }
}

/// I-04: an unknown manifest-record key is bound by the v3 manifest AAD.
#[test]
fn bd04_unknown_manifest_record_key_injected_is_manifest_tamper() {
    for (label, b, _) in bases() {
        let f = with_body(&b, |body| {
            let m = body.last_mut().unwrap();
            set(m, "x_injected", Value::Null);
        });
        assert_manifest_tamper(&format!("{label}: manifest record extra"), &f);
    }
}

/// 2026-12-23 (removal of formats 1 to 4, package 4g): bd06 at 5. 01 §9 "Version 5 is the only
/// format": "Header, key slots, manifest, record hashes and attachments are as in §2 to §4, with
/// 5 in every AAD, digest and record hash"; 01 §4 "What the manifest binds": an entry is
/// `[id, modified_at, record_hash]` or, with record unknown keys,
/// `[id, modified_at, record_hash, extras_digest]`; the manifest AAD carries both digests (86
/// bytes). Every committed format 5 fixture opens with the independent opener (which checks the
/// AADs at 5, the pairs, every record hash and every extras digest) and agrees with core on the
/// set of item records.
#[test]
fn bd06_independent_opener_opens_v5_fixtures_at_5() {
    let mut bad = vec![];
    for name in V5_FIXTURES {
        let b = fixture(name);
        if version_of(&b) != 5 {
            bad.push(format!("{name}: prefix version {}", version_of(&b)));
            continue;
        }
        let o = match indep::try_open_file(&b, FPW) {
            Ok(o) => o,
            Err(e) => {
                bad.push(format!("{name}: independent opener: {e}"));
                continue;
            }
        };
        let u = match core_unlock(&b) {
            Ok(u) => u,
            Err(e) => {
                bad.push(format!("{name}: core: {e:?}"));
                continue;
            }
        };
        let mut ours: Vec<Vec<u8>> = o.items.iter().map(|(id, _, _)| id.clone()).collect();
        ours.sort();
        let mut theirs: Vec<Vec<u8>> = u
            .items_including_deleted()
            .map(|i| i.id.as_bytes().to_vec())
            .collect();
        theirs.sort();
        if ours != theirs {
            bad.push(format!("{name}: item records differ from core's items"));
        }
        let entries = o.manifest.as_array().unwrap();
        if entries.len() != o.items.len() {
            bad.push(format!(
                "{name}: {} entries, {} records",
                entries.len(),
                o.items.len()
            ));
        }
        if !entries
            .iter()
            .all(|e| matches!(e.as_array().map(|a| a.len()), Some(3 | 4)))
        {
            bad.push(format!(
                "{name}: an entry is not [id, ma, record_hash(, digest)]"
            ));
        }
    }
    let aad = indep::manifest_aad(&[0; 16], 1, 5, Some(&[0; 32]), Some(&[0; 32]));
    assert_eq!(aad.len(), 86, "01 §4: the manifest AAD at 5 is 86 bytes");
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
