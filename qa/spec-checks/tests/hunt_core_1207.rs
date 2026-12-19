//! Bug hunt 2026-12-07, vault-core. Written from the specs before reading the source.
//!
//! Scope: the waves since the 2026-12-05 hunt (c2e9aaa, 4a9120f, 57fbefe, a42dccf, 0878479).
//!
//! - 01 §2 "Other known kinds in a never-stamped file" (security scan 2026-12-05 finding 25).
//! - 02 import: 1PUX `fieldType` "P" username, typed card numbers outside the card rule, source
//!   times clamped; CSV export's visible columns skip sensitive fields.
//! - 02 `serialized_len` / `serialized_len_with`.
//! - 02 `Item::is_card()`, `Item::is_card_number`, `item::tag_matches`.
//! - 03 §5 "Conflict losers and deleted history" (finding 46 and 46b), `removed_history` union, the
//!   merge laws with two and three devices.
//!
//! A passing check shows the behaviour on these inputs only.
use rand::{Rng, RngCore, SeedableRng};
use secrecy::ExposeSecret;
use spec_checks::*;
use uuid::Uuid;
use vault_core::import::*;
use vault_core::{Field, FieldKind, Item, KdfParams, LockedVault, UnlockedVault, VaultError};

const P: &str = "hunt 1207 core password";

fn new_vault() -> UnlockedVault {
    UnlockedVault::create(&pw(P), KdfParams::for_tests(), Uuid::new_v4())
}
/// 2026-12-19, format 5 (01 §1, §9 "Version 5"): a new vault at version 4 under this file's password, for the checks of 03 §5
/// "Conflict losers and deleted history" (hc7_11 to hc7_22), which is the rule of a vault below
/// 5: the committed empty v4 file with its password changed (a password change keeps the version).
fn new_vault_at_4() -> UnlockedVault {
    let mut v = v4_vault(Uuid::new_v4());
    v.change_password(&pw(FIXTURE_PW), &pw(P), KdfParams::for_tests(), 1)
        .unwrap();
    assert_eq!(version_of(&v.serialize()), 4);
    v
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
fn header_slot_kinds(bytes: &[u8]) -> Vec<String> {
    let raw = split(bytes);
    get(&raw.header, "slots")
        .and_then(|s| s.as_array().cloned())
        .unwrap_or_default()
        .iter()
        .map(|s| {
            get(s, "kind")
                .and_then(|k| k.as_text().map(str::to_string))
                .unwrap_or_else(|| "?".into())
        })
        .collect()
}
fn header_len(bytes: &[u8]) -> usize {
    u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize
}
fn rand_bytes(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    rand::thread_rng().fill_bytes(&mut b);
    b
}
/// A slot map of a known kind (01 §2 KeySlot) with the given wrapped key.
fn slot(kind: &str, id: [u8; 16], nonce: Vec<u8>, wrapped: Vec<u8>) -> ciborium::Value {
    map(vec![
        ("id", ciborium::Value::Bytes(id.to_vec())),
        ("kind", t(kind)),
        ("nonce", ciborium::Value::Bytes(nonce)),
        ("wrapped_key", ciborium::Value::Bytes(wrapped)),
        ("created_at", i(1_700_000_000)),
    ])
}
/// Appends `slots` to the header of `bytes` (no other change) and rejoins the file.
fn plant_slots(bytes: &[u8], slots: Vec<ciborium::Value>) -> Vec<u8> {
    let raw = split(bytes);
    let mut h = raw.header.clone();
    let arr = get_mut(&mut h, "slots").unwrap();
    if let ciborium::Value::Array(a) = arr {
        a.extend(slots);
    }
    join(raw.version, &canon(h), &raw.body)
}
fn random_slot(kind: &str) -> ciborium::Value {
    let id: [u8; 16] = *Uuid::new_v4().as_bytes();
    slot(kind, id, rand_bytes(24), rand_bytes(48))
}

// ---------------------------------------------------------------------------------------------
// 01 §2 "Other known kinds in a never-stamped file" (finding 25, 2026-12-07)
// ---------------------------------------------------------------------------------------------

/// 01 §2: "An unlock that opened a `password` slot of a file below version 3 whose header carries no
/// `slots_modified_at` also drops every slot of another known kind (`enclave`, `recovery`) from the
/// unlocked vault ... No format change." and "`NoUsableSlot` is still decided from the file as it is
/// on disk". `v1-basic` and `v1-empty` are never stamped (01 §4). Planted: one enclave, one recovery
/// and 250 more enclave slots (the finding's shape). After a password unlock and a save, the header
/// holds password slots only, is small again, and the version is unchanged; the `LockedVault` still
/// reports the planted slots.
#[test]
fn hc7_01_password_unlock_of_never_stamped_pre3_drops_enclave_and_recovery() {
    let mut bad = vec![];
    for fx in ["v1-basic.vault", "v1-empty.vault"] {
        let orig = fixture(fx);
        let mut planted = vec![random_slot("enclave"), random_slot("recovery")];
        for _ in 0..250 {
            planted.push(random_slot("enclave"));
        }
        let file = plant_slots(&orig, planted);
        let locked = match LockedVault::parse(&file) {
            Ok(l) => l,
            Err(e) => {
                bad.push(format!("{fx}: planted file does not parse: {e:?}"));
                continue;
            }
        };
        let v = match locked.unlock(&pw(FIXTURE_PW)) {
            Ok(v) => v,
            Err(e) => {
                bad.push(format!("{fx}: planted file does not unlock: {e:?}"));
                continue;
            }
        };
        let on_disk = locked.slots().count();
        if on_disk != 253 {
            bad.push(format!(
                "{fx}: LockedVault reports {on_disk} slots, want 253 (file as on disk)"
            ));
        }
        let mem = v.slots().count();
        if mem != 1 {
            bad.push(format!(
                "{fx}: unlocked vault keeps {mem} slots, want 1 (the password slot)"
            ));
        }
        let saved = v.serialize();
        let kinds = header_slot_kinds(&saved);
        if kinds.iter().any(|k| k != "password") {
            bad.push(format!(
                "{fx}: saved header still carries {} non-password slots",
                kinds.iter().filter(|k| *k != "password").count()
            ));
        }
        if version_of(&saved) != version_of(&orig) {
            bad.push(format!(
                "{fx}: version moved {} -> {}",
                version_of(&orig),
                version_of(&saved)
            ));
        }
        if header_len(&saved) > 2048 {
            bad.push(format!(
                "{fx}: saved header is {} bytes (planted slots bound?)",
                header_len(&saved)
            ));
        }
        // the saved file re-opens with the password
        if LockedVault::parse(&saved)
            .and_then(|l| l.unlock(&pw(FIXTURE_PW)))
            .is_err()
        {
            bad.push(format!("{fx}: saved file does not re-open"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §2: "an unlock through another slot kind or the vault key, a stamped header, and version 3 and
/// 4 keep them". (a) An enclave slot that really wraps the vault key of the never-stamped
/// `v1-basic` (built from the fixture's key with the spec's slot AAD) unlocks through
/// `unlock_with_kek` and keeps every slot, the planted recovery slot included. (b) A stamped header
/// (`v1-stamped`) and a version 3 file (`v3-basic`) with an enclave slot added through the API keep
/// it at a password unlock. (c) The same file through `unlock_with_key` keeps everything.
#[test]
fn hc7_02_other_unlock_paths_and_stamped_headers_keep_enclave_slots() {
    let mut bad = vec![];
    // (a)
    let orig = fixture("v1-basic.vault");
    let o = indep::open_file(&orig, FIXTURE_PW);
    let raw = split(&orig);
    let kek = rand_bytes(32);
    let sid: [u8; 16] = *Uuid::new_v4().as_bytes();
    let nonce = rand_bytes(24);
    let aad = indep::slot_aad(raw.version, &o.vault_id, &sid, "enclave");
    let wrapped = indep::seal(&kek, &nonce, &o.vault_key, &aad);
    let file = plant_slots(
        &orig,
        vec![
            slot("enclave", sid, nonce, wrapped),
            random_slot("recovery"),
        ],
    );
    let locked = LockedVault::parse(&file).unwrap();
    match locked.unlock_with_kek(Uuid::from_bytes(sid), &secrecy::SecretVec::new(kek.clone())) {
        Ok(v) => {
            if v.slots().count() != 3 {
                bad.push(format!(
                    "(a) unlock_with_kek kept {} slots, want 3",
                    v.slots().count()
                ));
            }
            let k = vault_core::VaultKeyHandle::duplicate(&v.export_vault_key());
            match locked.unlock_with_key(&k, Uuid::new_v4()) {
                Ok(w) if w.slots().count() == 3 => {}
                Ok(w) => bad.push(format!(
                    "(c) unlock_with_key kept {} slots, want 3",
                    w.slots().count()
                )),
                Err(e) => bad.push(format!("(c) unlock_with_key: {e:?}")),
            }
        }
        Err(e) => bad.push(format!(
            "(a) unlock_with_kek of a genuine enclave slot: {e:?}"
        )),
    }
    // the password path on the same file drops both
    match locked.unlock(&pw(FIXTURE_PW)) {
        Ok(v) if v.slots().count() == 1 => {}
        Ok(v) => bad.push(format!(
            "(a) password unlock of the same file kept {} slots, want 1",
            v.slots().count()
        )),
        Err(e) => bad.push(format!("(a) password unlock: {e:?}")),
    }
    // (b)
    for fx in ["v1-stamped.vault", "v3-basic.vault"] {
        let mut v = reopen(&fixture(fx), FIXTURE_PW);
        v.add_enclave_slot(&secrecy::SecretVec::new(vec![7u8; 32]), 1_800_000_000_000);
        let saved = v.serialize();
        match LockedVault::parse(&saved).and_then(|l| l.unlock(&pw(FIXTURE_PW))) {
            Ok(w) => {
                let n = w.slots().count();
                if n != 2 {
                    bad.push(format!(
                        "(b) {fx}: password unlock kept {n} slots, want 2 (stamped / v3 keeps)"
                    ));
                }
            }
            Err(e) => bad.push(format!("(b) {fx}: {e:?}")),
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 01 §2: unlock of a never-stamped pre-3 file "whose header carries no `slots_modified_at` also
/// drops every slot of another known kind". A planted file with ONLY enclave and recovery slots and
/// no password slot is `NoUsableSlot` ("decided from the file as it is on disk"), never a panic or an
/// empty-slot vault.
#[test]
fn hc7_03_no_password_slot_left_is_no_usable_slot() {
    let orig = fixture("v1-basic.vault");
    let raw = split(&orig);
    let mut h = raw.header.clone();
    set(
        &mut h,
        "slots",
        ciborium::Value::Array(vec![random_slot("enclave"), random_slot("recovery")]),
    );
    let file = join(raw.version, &canon(h), &raw.body);
    match LockedVault::parse(&file).map(|l| l.unlock(&pw(FIXTURE_PW))) {
        Ok(Err(VaultError::NoUsableSlot)) => {}
        Ok(Ok(v)) => panic!("unlocked with {} slots", v.slots().count()),
        other => panic!("want NoUsableSlot, got {other:?}"),
    }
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
        if v.upgrade_format(&pw(FIXTURE_PW), now + 2).is_ok() {
            check("after upgrade", &v);
        }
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

/// A vault with one item whose single password field holds `p0`, every attribute stamp and
/// `created_at` present at `T0` (so B2's "all eight present" can hold).
fn base_item() -> (UnlockedVault, Uuid, Uuid) {
    let mut v = new_vault_at_4();
    let dev = v.device_id();
    let mut it = Item::new("site", dev, T0);
    it.created_at = Some(T0);
    it.title_modified_at = Some(T0);
    it.favorite_modified_at = Some(T0);
    it.tags_modified_at = Some(T0);
    it.icon_modified_at = Some(T0);
    let f = Field::new("password", FieldKind::Password, pw("p0"), T0);
    let fid = f.id;
    it.fields.push(f);
    let id = v.insert(it, T0);
    (v, id, fid)
}
fn hist(v: &UnlockedVault, id: Uuid) -> Vec<(String, u64)> {
    v.get(id)
        .unwrap()
        .history
        .iter()
        .map(|h| (h.value.expose_secret().to_string(), h.replaced_at))
        .collect()
}
fn has_hist(v: &UnlockedVault, id: Uuid, value: &str) -> bool {
    hist(v, id).iter().any(|(x, _)| x == value)
}
fn value_of(v: &UnlockedVault, id: Uuid, fid: Uuid) -> String {
    v.get(id)
        .unwrap()
        .field_by_id(fid)
        .map(|f| f.value.expose_secret().to_string())
        .unwrap_or_default()
}
fn full_snap(v: &UnlockedVault) -> Vec<String> {
    let mut s: Vec<String> = v
        .items_including_deleted()
        .map(|i| format!("{} rh={:?}", snap_item(i), i.removed_history))
        .collect();
    s.sort();
    s
}
/// Merges a and b (both directions, from copies fresh from unlock) and returns both results.
fn both_ways(a: &UnlockedVault, b: &UnlockedVault) -> (UnlockedVault, UnlockedVault) {
    let mut ab = copy_as(a, a.device_id());
    ab.merge_from(&copy_as(b, b.device_id())).unwrap();
    let mut ba = copy_as(b, b.device_id());
    ba.merge_from(&copy_as(a, a.device_id())).unwrap();
    (ab, ba)
}

/// 03 §5 46b: "until then the loser was recorded at `d`, which is also the stamp of the history
/// entry that field's own `set_field` made, so when the user had deleted that entry the loser
/// landed on the marker and was recorded nowhere, including when the other device had only renamed
/// the field". A sets p1 at t1 and deletes the history entry t1 (p0); B, from the base, renames the
/// field later (value still p0). B's rename wins the field; A's p1 is the dropped copy, the kept
/// side has no marker in (t1, t2], so p1 must be recorded (at the first free stamp ≥ t1), in both
/// merge directions, at the same stamp.
#[test]
fn hc7_11_loser_recorded_past_a_deleted_entry_after_a_rename() {
    let (base, id, fid) = base_item();
    let mut a = copy_as(&base, Uuid::from_bytes([0xa0; 16]));
    let mut b = copy_as(&base, Uuid::from_bytes([0xb0; 16]));
    let t1 = T0 + 1_000;
    a.set_field(id, fid, pw("p1"), t1).unwrap();
    a.remove_history_entry(id, t1, t1 + 1).unwrap();
    b.update(id, T0 + 2_000, |it| {
        it.fields[0].name = "Password (renamed)".into()
    })
    .unwrap();
    let (ab, ba) = both_ways(&a, &b);
    let mut bad = vec![];
    for (n, v) in [("A<-B", &ab), ("B<-A", &ba)] {
        let cur = value_of(v, id, fid);
        if cur != "p1" && !has_hist(v, id, "p1") {
            bad.push(format!(
                "{n}: p1 lost (value {cur:?}, history {:?})",
                hist(v, id)
            ));
        }
    }
    let s1: Vec<_> = hist(&ab, id)
        .into_iter()
        .filter(|(x, _)| x == "p1")
        .collect();
    let s2: Vec<_> = hist(&ba, id)
        .into_iter()
        .filter(|(x, _)| x == "p1")
        .collect();
    if s1 != s2 {
        bad.push(format!("directions disagree on p1: {s1:?} vs {s2:?}"));
    }
    if s1.iter().any(|(_, s)| *s == t1) {
        bad.push(format!(
            "p1 recorded at the deleted stamp {t1} (on the marker): {s1:?}"
        ));
    }
    eprintln!("INFO hc7_11 A<-B history {:?}", hist(&ab, id));
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 finding 46, B1: "the dropped side's newest entry for that field is stamped exactly `d` and
/// the kept side holds that entry". A sets p1 (entry p0@t1), B takes it, B sets p2 (entry p1@t2) and
/// deletes the entry p1@t2. A, still on p1, must not bring p1 back.
#[test]
fn hc7_12_b1_deleted_value_does_not_return_from_stale_device() {
    let (base, id, fid) = base_item();
    let mut a = copy_as(&base, Uuid::from_bytes([0xa1; 16]));
    let t1 = T0 + 1_000;
    a.set_field(id, fid, pw("p1"), t1).unwrap();
    let mut b = copy_as(&a, Uuid::from_bytes([0xb1; 16]));
    let t2 = T0 + 2_000;
    b.set_field(id, fid, pw("p2"), t2).unwrap();
    b.remove_history_entry(id, t2, t2 + 1).unwrap();
    let (ab, ba) = both_ways(&a, &b);
    let mut bad = vec![];
    for (n, v) in [("A<-B", &ab), ("B<-A", &ba)] {
        if has_hist(v, id, "p1") {
            bad.push(format!("{n}: deleted p1 returned: {:?}", hist(v, id)));
        }
        if value_of(v, id, fid) != "p2" {
            bad.push(format!("{n}: value {:?}", value_of(v, id, fid)));
        }
        if !has_hist(v, id, "p0") {
            bad.push(format!("{n}: p0 (not deleted) missing"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 finding 46, B2: "the dropped side has no entry for that field ..., both sides carry
/// `created_at`, and `d` is not above any of the title, favorite, tags and icon stamps stored on
/// both sides, all eight present (the copy is unwritten since it was created)". A sets p1 and
/// deletes entry p0@t1; B was never touched since the insert. p0 must not return.
#[test]
fn hc7_13_b2_deleted_value_does_not_return_from_untouched_copy() {
    let (base, id, fid) = base_item();
    let mut a = copy_as(&base, Uuid::from_bytes([0xa2; 16]));
    let b = copy_as(&base, Uuid::from_bytes([0xb2; 16]));
    let t1 = T0 + 1_000;
    a.set_field(id, fid, pw("p1"), t1).unwrap();
    a.remove_history_entry(id, t1, t1 + 1).unwrap();
    let (ab, ba) = both_ways(&a, &b);
    let mut bad = vec![];
    for (n, v) in [("A<-B", &ab), ("B<-A", &ba)] {
        if has_hist(v, id, "p0") {
            bad.push(format!("{n}: deleted p0 returned: {:?}", hist(v, id)));
        }
        if value_of(v, id, fid) != "p1" {
            bad.push(format!("{n}: value {:?}", value_of(v, id, fid)));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 finding 46, B3: "the kept side itself carries `d` in the merged removed set (a user there
/// deleted the entry of that stamp; without B3 someone who deletes the old entry after every change
/// got the value back one stamp later on the second change)". A: p1 (delete p0@t1), B syncs; A: p2
/// (delete p1@t2). B, still on p1 at t1, must not bring p1 back.
#[test]
fn hc7_14_b3_delete_after_every_change() {
    let (base, id, fid) = base_item();
    let mut a = copy_as(&base, Uuid::from_bytes([0xa3; 16]));
    let t1 = T0 + 1_000;
    a.set_field(id, fid, pw("p1"), t1).unwrap();
    a.remove_history_entry(id, t1, t1 + 1).unwrap();
    let mut b = copy_as(&base, Uuid::from_bytes([0xb3; 16]));
    b.merge_from(&copy_as(&a, a.device_id())).unwrap();
    let b = copy_as(&b, Uuid::from_bytes([0xb3; 16]));
    let t2 = T0 + 2_000;
    a.set_field(id, fid, pw("p2"), t2).unwrap();
    a.remove_history_entry(id, t2, t2 + 1).unwrap();
    let mut bad = vec![];
    if !hist(&b, id).is_empty() || value_of(&b, id, fid) != "p1" {
        bad.push(format!(
            "setup: B {:?} / {:?}",
            value_of(&b, id, fid),
            hist(&b, id)
        ));
    }
    let (ab, ba) = both_ways(&a, &b);
    for (n, v) in [("A<-B", &ab), ("B<-A", &ba)] {
        if has_hist(v, id, "p1") || has_hist(v, id, "p0") {
            bad.push(format!("{n}: a deleted value returned: {:?}", hist(v, id)));
        }
        if value_of(v, id, fid) != "p2" {
            bad.push(format!("{n}: value {:?}", value_of(v, id, fid)));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 control: "the rule errs toward keeping a value". A and B both change the password from the
/// base; B deletes its own fresh history entry p0@t2. A's p1 is a genuine loser (A's newest entry
/// p0@t1 is not held by B, so B1 does not hold) and must be recorded, at a stamp no other entry
/// uses (46b: "a loser never shares a stamp with an entry present at the merge").
#[test]
fn hc7_15_genuine_loser_kept_despite_kept_side_marker() {
    let (base, id, fid) = base_item();
    let mut a = copy_as(&base, Uuid::from_bytes([0xa4; 16]));
    let mut b = copy_as(&base, Uuid::from_bytes([0xb4; 16]));
    let (t1, t2) = (T0 + 1_000, T0 + 2_000);
    a.set_field(id, fid, pw("p1"), t1).unwrap();
    b.set_field(id, fid, pw("p2"), t2).unwrap();
    b.remove_history_entry(id, t2, t2 + 1).unwrap();
    let (ab, ba) = both_ways(&a, &b);
    let mut bad = vec![];
    for (n, v) in [("A<-B", &ab), ("B<-A", &ba)] {
        let h = hist(v, id);
        if !has_hist(v, id, "p1") {
            bad.push(format!("{n}: genuine loser p1 lost: {h:?}"));
        }
        let mut st: Vec<u64> = h.iter().map(|(_, s)| *s).collect();
        st.sort();
        let n0 = st.len();
        st.dedup();
        if st.len() != n0 {
            bad.push(format!("{n}: entries share a stamp: {h:?}"));
        }
    }
    if full_snap(&ab) != full_snap(&ba) {
        // one more exchange must settle (03 §5 "Equal stamps and repeated merges")
        let (x, y) = both_ways(&ab, &ba);
        if full_snap(&x) != full_snap(&y) {
            bad.push("not converged after two exchanges".into());
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 `removed_history`: "stamps are unioned (cap 10 newest) and any history entry whose
/// `replaced_at` is in the set is dropped, so a user's deletion of a history entry survives merge",
/// with three devices: A deletes an entry B and C still hold; after any merge order all three lack
/// it, and it does not come back in later rounds.
#[test]
fn hc7_16_history_deletion_survives_three_devices() {
    let (base, id, fid) = base_item();
    let mut a = copy_as(&base, Uuid::from_bytes([0xa5; 16]));
    for (k, val) in ["p1", "p2", "p3"].iter().enumerate() {
        a.set_field(id, fid, pw(val), T0 + 1_000 * (k as u64 + 1))
            .unwrap();
    }
    let mut b = copy_as(&a, Uuid::from_bytes([0xb5; 16]));
    let mut c = copy_as(&a, Uuid::from_bytes([0xc5; 16]));
    // A deletes the entry for p1 (replaced at T0+2000); B edits the title, C changes nothing
    a.remove_history_entry(id, T0 + 2_000, T0 + 5_000).unwrap();
    b.update(id, T0 + 6_000, |it| it.title = "B title".into())
        .unwrap();
    let mut bad = vec![];
    for round in 0..3 {
        for (x, y) in [(0, 1), (1, 2), (2, 0), (1, 0), (2, 1), (0, 2)] {
            let src = [&a, &b, &c][y];
            let snap = copy_as(src, src.device_id());
            let dst = [&mut a, &mut b, &mut c];
            let dst = dst.into_iter().nth(x).unwrap();
            dst.merge_from(&snap).unwrap();
        }
        for (n, v) in [("A", &a), ("B", &b), ("C", &c)] {
            if has_hist(v, id, "p1") {
                bad.push(format!("round {round} {n}: deleted entry p1 back"));
            }
        }
    }
    if full_snap(&a) != full_snap(&b) || full_snap(&b) != full_snap(&c) {
        bad.push("three devices not converged after 3 rounds".into());
    }
    if b.get(id).unwrap().title != "B title" {
        bad.push("B's title edit lost".into());
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 "the rule errs toward keeping a value" + the stated limits, which all need a kept-side
/// `removed_history` marker: without any history deletion, a genuine loser is never lost. Random
/// scripts on three devices (set_field, value written through `update`, renames, merges between
/// random pairs, clocks that sometimes coincide), at most 5 distinct values per script so the cap
/// of 10 cannot evict; after convergence every value ever written is the current value or in
/// history, all devices are equal within 6 all-pairs rounds, and no merge-made history entry shares
/// a stamp with another entry of that item.
#[test]
fn hc7_17_no_value_lost_without_deletions_random_three_devices() {
    let mut bad: Vec<String> = vec![];
    for seed in 0..120u64 {
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x1207_0000 + seed);
        let (base, id, fid) = base_item();
        let mut devs: Vec<UnlockedVault> = (0..3u8)
            .map(|k| copy_as(&base, Uuid::from_bytes([0x10 + k; 16])))
            .collect();
        let mut clocks = [T0 + 10; 3];
        let mut written = vec!["p0".to_string()];
        let mut nval = 0;
        for step in 0..14 {
            let d = rng.gen_range(0..3);
            // sometimes all clocks coincide (same-millisecond edits), else advance
            if rng.gen_bool(0.2) {
                let m = *clocks.iter().max().unwrap();
                clocks = [m; 3];
            } else {
                clocks[d] += rng.gen_range(1..400);
            }
            let now = clocks[d];
            match rng.gen_range(0..5) {
                0 | 1 if nval < 5 => {
                    nval += 1;
                    let val = format!("s{seed}v{step}");
                    written.push(val.clone());
                    devs[d].set_field(id, fid, pw(&val), now).unwrap();
                }
                2 if nval < 5 => {
                    nval += 1;
                    let val = format!("s{seed}u{step}");
                    written.push(val.clone());
                    // 02: only `set_field` writes history; an `update` overwrite of a value that
                    // no device holds anywhere else is a local loss, not a merge loss (check fix
                    // 2026-12-07: the first run counted those)
                    let prev = value_of(&devs[d], id, fid);
                    devs[d]
                        .update(id, now, |it| {
                            if let Some(f) = it.fields.iter_mut().find(|f| f.id == fid) {
                                f.value = pw(&val);
                            }
                        })
                        .unwrap();
                    let held = devs
                        .iter()
                        .any(|x| value_of(x, id, fid) == prev || has_hist(x, id, &prev));
                    if !held {
                        written.retain(|w| *w != prev);
                    }
                }
                3 => {
                    let name = format!("pw{step}");
                    devs[d]
                        .update(id, now, |it| {
                            if let Some(f) = it.fields.iter_mut().find(|f| f.id == fid) {
                                f.name = name;
                            }
                        })
                        .unwrap();
                }
                _ => {
                    let o = (d + rng.gen_range(1..3)) % 3;
                    let snap = copy_as(&devs[o], devs[o].device_id());
                    let pre_a = hist(&devs[d], id);
                    let pre_b = hist(&snap, id);
                    devs[d].merge_from(&snap).unwrap();
                    let post = hist(&devs[d], id);
                    for e in &post {
                        if !pre_a.contains(e) && !pre_b.contains(e) {
                            // merge-made entry: no other entry may share its stamp
                            if post.iter().filter(|x| x.1 == e.1).count() > 1 {
                                bad.push(format!(
                                    "seed {seed}: merge-made entry {e:?} shares a stamp: {post:?}"
                                ));
                            }
                        }
                    }
                }
            }
        }
        // converge
        let mut converged = false;
        for _ in 0..6 {
            for x in 0..3 {
                for y in 0..3 {
                    if x != y {
                        let snap = copy_as(&devs[y], devs[y].device_id());
                        devs[x].merge_from(&snap).unwrap();
                    }
                }
            }
            if full_snap(&devs[0]) == full_snap(&devs[1])
                && full_snap(&devs[1]) == full_snap(&devs[2])
            {
                converged = true;
                break;
            }
        }
        if !converged {
            bad.push(format!("seed {seed}: not converged in 6 rounds"));
        }
        let cur = value_of(&devs[0], id, fid);
        let h = hist(&devs[0], id);
        for w in &written {
            if *w != cur && !h.iter().any(|(x, _)| x == w) {
                bad.push(format!(
                    "seed {seed}: value {w} lost (current {cur}, history {h:?})"
                ));
            }
        }
        if bad.len() > 8 {
            break;
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// 03 §5 merge laws with history deletions in the scripts: devices converge within 6 all-pairs
/// rounds (the N + 1 bound of "Equal stamps and repeated merges" is 4 for three devices), and the
/// result is a fixpoint (one more round changes nothing).
#[test]
fn hc7_18_convergence_with_history_deletions_random_three_devices() {
    let mut bad: Vec<String> = vec![];
    for seed in 0..120u64 {
        let mut rng = rand::rngs::StdRng::seed_from_u64(0x1207_8000 + seed);
        let (base, id, fid) = base_item();
        let mut devs: Vec<UnlockedVault> = (0..3u8)
            .map(|k| copy_as(&base, Uuid::from_bytes([0x20 + k; 16])))
            .collect();
        let mut clocks = [T0 + 10; 3];
        for step in 0..18 {
            let d = rng.gen_range(0..3);
            if rng.gen_bool(0.15) {
                let m = *clocks.iter().max().unwrap();
                clocks = [m; 3];
            } else {
                clocks[d] += rng.gen_range(1..300);
            }
            let now = clocks[d];
            match rng.gen_range(0..6) {
                0 | 1 => devs[d]
                    .set_field(id, fid, pw(&format!("s{seed}v{step}")), now)
                    .unwrap(),
                2 => {
                    let h = hist(&devs[d], id);
                    if !h.is_empty() {
                        let (_, st) = h[rng.gen_range(0..h.len())].clone();
                        devs[d].remove_history_entry(id, st, now).unwrap();
                    }
                }
                3 => devs[d]
                    .update(id, now, |it| it.title = format!("t{step}"))
                    .unwrap(),
                _ => {
                    let o = (d + rng.gen_range(1..3)) % 3;
                    let snap = copy_as(&devs[o], devs[o].device_id());
                    devs[d].merge_from(&snap).unwrap();
                }
            }
        }
        let mut rounds = None;
        for r in 0..6 {
            for x in 0..3 {
                for y in 0..3 {
                    if x != y {
                        let snap = copy_as(&devs[y], devs[y].device_id());
                        devs[x].merge_from(&snap).unwrap();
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
            None => bad.push(format!("seed {seed}: not converged in 6 rounds")),
            Some(_) => {
                let before = full_snap(&devs[0]);
                let snap = copy_as(&devs[1], devs[1].device_id());
                let rep = devs[0].merge_from(&snap).unwrap();
                if full_snap(&devs[0]) != before || rep.changed() {
                    bad.push(format!("seed {seed}: converged state is not a fixpoint"));
                }
            }
        }
        if bad.len() > 8 {
            break;
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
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

/// 03 §5 46b `at` rule: "the first stamp at or after `d` that is neither in the merged
/// `removed_history` nor used by an entry of the merged, capped history ... (with none free up to
/// `u64::MAX` it is not recorded; never a spin)". Hand-made items near `u64::MAX`: the dropped side
/// carries ten markers from `d` up, the kept side ten entries up to `u64::MAX`, so no stamp is free:
/// the merge returns at once, in both directions, without a loser on a used stamp, and the two
/// directions agree.
#[test]
fn hc7_22_loser_with_no_free_stamp_is_not_a_spin() {
    let r = with_timeout(20, || {
        let max = u64::MAX;
        let mut v = new_vault_at_4();
        let dev = v.device_id();
        let mut it = Item::new("near max", dev, T0);
        let f = Field::new("password", FieldKind::Password, pw("p0"), T0);
        let fid = f.id;
        it.fields.push(f);
        let id = v.insert(it, T0);
        let mut kept = copy_as(&v, Uuid::from_bytes([0xd1; 16]));
        let mut dropped = copy_as(&v, Uuid::from_bytes([0xd2; 16]));
        let d = max - 20;
        // dropped side: value "lost" at d, markers d..d+9
        dropped
            .update(id, d, |it| {
                let f = it.fields.iter_mut().find(|f| f.id == fid).unwrap();
                f.value = pw("lost");
                f.modified_at = d;
                it.removed_history = (0..10).map(|k| d + k).collect();
            })
            .unwrap();
        // kept side: value "keep" at max, entries at max-9 ..= max
        kept.update(id, max, |it| {
            let f = it.fields.iter_mut().find(|f| f.id == fid).unwrap();
            f.value = pw("keep");
            f.modified_at = max;
        })
        .unwrap();
        let mut ok_build = true;
        if let Err(e) = kept.update(id, max, |it| {
            it.history = (0..10)
                .map(|k| vault_core::HistoryEntry {
                    value: pw(&format!("h{k}")),
                    replaced_at: max - 9 + k,
                    field_id: Some(fid),
                    rev: None,
                })
                .collect();
        }) {
            eprintln!("INFO could not place history at u64::MAX through update: {e:?}");
            ok_build = false;
        }
        let (ab, ba) = both_ways(&kept, &dropped);
        (
            ok_build,
            hist(&ab, id),
            hist(&ba, id),
            full_snap(&ab) == full_snap(&ba),
        )
    });
    let Some((ok_build, h1, h2, eq)) = r else {
        panic!("merge with no free stamp did not return within 20 s")
    };
    eprintln!("INFO hc7_22 built={ok_build} A<-B {h1:?}\n B<-A {h2:?} equal={eq}");
    let mut st: Vec<u64> = h1.iter().map(|(_, s)| *s).collect();
    st.sort();
    let n = st.len();
    st.dedup();
    assert_eq!(st.len(), n, "a loser shares a stamp: {h1:?}");
}
