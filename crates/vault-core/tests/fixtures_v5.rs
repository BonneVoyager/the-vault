//! The format 5 fixtures that carry what an upgrade from formats 1 to 4 left inside a
//! version 5 file (01 §9): `v5-from-<old>.vault` (each an older fixture upgraded) and the
//! diverged pair `v5-twin-a` / `v5-twin-b` with their common ancestor `v5-twin-base`; and
//! `v5-rich` / `v5-fleet`, the two bases of the in-crate format 5 tests (`write5_tests::five`
//! and `fleet5::Fleet::at_five`; their provenance test is in `src/vault/format5_tests.rs`).
//! Derived value ids, the legacy `removed_history` list, unset per-attribute stamps, legacy
//! tombstones and a header at key epoch 0 exist in files at 5 only because of such pasts,
//! and nothing can write them again once formats 1 to 4 are gone.
//!
//! **These tests must keep passing after formats 1 to 4 are removed**: they read no fixture
//! below 5, never call `upgrade_format`, and do not use `tests/common` (which embeds older
//! fixtures). Expectations are literals. How the files were made, and the check that they
//! are today's upgrade of their sources, is `tests/fixtures_v5_provenance.rs` (deleted with
//! formats 1 to 4). Nothing here prints a concealed value or any byte of a value id.

use ciborium::Value;
use vault_core::format::{VaultFile, encode_item_plain_for};
use vault_core::{
    ExposeSecret, Field, FieldKind, Item, LockedVault, Rev, SecretString, UnlockedVault, Uuid,
};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
const PASSWORD: &str = "correct horse battery staple";
/// Stamps are shown relative to this one (the `T0` of `tests/fixtures.rs`).
const T0: i128 = 1_700_000_000_000;

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}.vault")).unwrap()
}

/// Parses `name`, checks version 5 and the test KDF, unlocks it with the shared password.
fn open(name: &str) -> (Vec<u8>, UnlockedVault) {
    let bytes = read(name);
    assert_eq!(&bytes[4..6], &[0, 5], "{name}: prefix version 5");
    let locked = LockedVault::parse(&bytes).unwrap();
    assert_eq!(locked.header().format_version, 5, "{name}");
    let k = locked.kdf_params();
    assert_eq!((k.m_cost_kib, k.t_cost, k.p_cost), (8192, 1, 1), "{name}");
    let vault = locked.unlock(&SecretString::new(PASSWORD.into())).unwrap();
    (bytes, vault)
}

fn text(s: &str) -> Value {
    Value::Text(s.into())
}

fn entry<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter().find(|(k, _)| *k == text(key)).map(|(_, v)| v)
}

/// The header map as it lies in the file, without the crate's header reader.
fn raw_header(bytes: &[u8]) -> Vec<(Value, Value)> {
    let len = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
    match ciborium::from_reader(&bytes[10..10 + len]) {
        Ok(Value::Map(map)) => map,
        _ => panic!("header map"),
    }
}

/// The UUID version nibble of a value id is 5 (the crate's `Rev::is_derived` is not
/// public), read through the public payload encoder. Nothing of the id is printed.
fn is_derived(rev: &Rev) -> bool {
    let mut probe = Item::new("", Uuid::nil(), 1);
    let mut f = Field::new("", FieldKind::Text, SecretString::new(String::new()), 1);
    f.rev = Some(rev.clone());
    probe.fields.push(f);
    let payload = encode_item_plain_for(5, &probe);
    let Ok(Value::Map(item)) = ciborium::from_reader::<Value, _>(&payload[..]) else {
        panic!("payload")
    };
    let Some(Value::Array(fields)) = entry(&item, "fields") else {
        panic!("fields")
    };
    let Value::Map(f) = &fields[0] else {
        panic!("field")
    };
    let Some(Value::Bytes(b)) = entry(f, "rev") else {
        panic!("rev")
    };
    b.len() == 16 && b[6] >> 4 == 5
}

fn at(t: u64) -> String {
    format!("{:+}", i128::from(t) - T0)
}

fn kind(rev: &Rev) -> char {
    if is_derived(rev) { 'D' } else { 'R' }
}

/// One line for the header, then per item (id order) one line and one per field, history
/// entry and non-empty marker list. A concealed value shows as `*`, a value id as `D`
/// (derived) or `R` (random), a stamp relative to `T0`.
fn summary(bytes: &[u8], v: &UnlockedVault) -> Vec<String> {
    let h = v.header();
    let raw_epoch = entry(&raw_header(bytes), "key_epoch").cloned();
    let file = VaultFile::parse(bytes).unwrap();
    let records = file.items.iter().filter(|r| !r.extras.is_empty()).count();
    let slot_extras: usize = h
        .slots
        .iter()
        .filter_map(|s| s.as_key())
        .map(|s| s.extras.len())
        .sum();
    let raw_epoch = match raw_epoch {
        None => "absent".to_owned(),
        Some(Value::Integer(n)) => u64::try_from(n).map_or("?".to_owned(), |n| n.to_string()),
        Some(_) => "not an integer".to_owned(),
    };
    let mut out = vec![format!(
        "header epoch {} key {raw_epoch} stamp {} by {} slots {} unknown {}/{}/{}/{}/{}",
        h.key_epoch,
        h.slots_modified_at
            .map_or("-".to_owned(), |s| s.to_string()),
        h.slots_device_id
            .map_or("-".to_owned(), |d| format!("{:02x}..", d.as_bytes()[0])),
        h.slots.len(),
        h.extras.len(),
        h.kdf_extras.len(),
        slot_extras,
        records,
        file.manifest.extras.len(),
    )];
    for item in v.items_including_deleted() {
        let state = match item.deleted_at {
            None => "live".to_owned(),
            Some(d) => format!(
                "deleted {} {} {}",
                at(d),
                if item.is_trashed() { "trash" } else { "out" },
                if item.has_content() { "full" } else { "empty" }
            ),
        };
        let stamps = [
            (item.title_modified_at, 'T'),
            (item.favorite_modified_at, 'F'),
            (item.tags_modified_at, 'G'),
            (item.icon_modified_at, 'I'),
        ];
        let stamps: String = stamps
            .iter()
            .map(|(s, c)| if s.is_some() { *c } else { '-' })
            .collect();
        out.push(format!(
            "{} [{state}] m {} c {} {stamps} tags {:?} icon {} x {}",
            item.title,
            at(item.modified_at),
            item.created_at.map_or("-".to_owned(), at),
            item.tags,
            item.icon
                .as_ref()
                .map_or("-".to_owned(), |i| format!("{}:{}", i.kind, i.value)),
            item.extras.len(),
        ));
        for f in &item.fields {
            let value = if f.kind.is_sensitive() {
                "*".to_owned()
            } else {
                format!("{:?}", f.value.expose_secret())
            };
            let prior: Vec<String> = f
                .prior
                .iter()
                .map(|(r, s)| format!("{}{}", kind(r), at(*s)))
                .collect();
            out.push(format!(
                "  {}:{} {value} {} m {} prior [{}] icon {} x {}",
                f.name,
                f.kind_str(),
                f.rev.as_ref().map_or('-', kind),
                at(f.modified_at),
                prior.join(","),
                f.icon_name().unwrap_or("-"),
                f.extras.len(),
            ));
        }
        for e in &item.history {
            let owner = match e.field_id {
                None => "-".to_owned(),
                Some(fid) => item
                    .field_by_id(fid)
                    .map_or("gone".to_owned(), |f| f.name.clone()),
            };
            out.push(format!(
                "  history {owner} {} {}",
                e.rev.as_ref().map_or('-', kind),
                at(e.replaced_at)
            ));
        }
        if !item.removed_history.is_empty() {
            let all: Vec<String> = item.removed_history.iter().map(|s| at(*s)).collect();
            out.push(format!("  removed_history [{}]", all.join(",")));
        }
        if !item.removed_history_ids.is_empty() {
            let all: Vec<String> = item
                .removed_history_ids
                .iter()
                .map(|m| format!("{}{}", kind(&m.rev), at(m.removed_at)))
                .collect();
            out.push(format!("  removed_history_ids [{}]", all.join(",")));
        }
        if !item.removed_fields.is_empty() {
            let all: Vec<String> = item
                .removed_fields
                .iter()
                .map(|m| at(m.removed_at))
                .collect();
            out.push(format!("  removed_fields [{}]", all.join(",")));
        }
        for r in &item.attachments {
            out.push(format!(
                "  attachment {} {} {} chunks {}",
                r.name,
                r.size,
                at(r.added_at),
                r.chunk_count()
            ));
        }
        if !item.removed_attachments.is_empty() {
            out.push(format!(
                "  removed_attachments {}",
                item.removed_attachments.len()
            ));
        }
    }
    out
}

const NAMES: [&str; 15] = [
    "v5-from-v1-basic",
    "v5-from-v1-attach",
    "v5-from-v1-icon",
    "v5-from-v2-trash-legacy",
    "v5-from-v2-field-icon",
    "v5-from-v3-meta",
    "v5-from-v4-basic",
    "v5-from-v4-epoch",
    "v5-from-v4-meta",
    "v5-twin-base",
    "v5-twin-a",
    "v5-twin-b",
    "v5-rich",
    "v5-fleet",
    "v5-unstamped",
];

/// What each file holds, as [`summary`] renders it. Written from the files as committed on
/// 2026-12-22 and checked by hand against what their sources held (module docs of
/// `tests/fixtures.rs`) and against the provenance test.
#[rustfmt::skip]
const EXPECTED: [(&str, &[&str]); 15] = [
    ("v5-from-v1-basic", &[
        "header epoch 0 key absent stamp 1 by 55.. slots 1 unknown 0/0/0/0/0",
        "GitHub [live] m +3 c - ---- tags [\"dev\"] icon - x 1",
        "  username:text \"chris@example.com\" D m +0 prior [] icon - x 0",
        "  password:password * D m +1 prior [] icon - x 0",
        "  url:url \"https://github.com\" D m +2 prior [] icon - x 0",
        "  totp:totp * D m +3 prior [] icon - x 0",
        "Wifi [live] m +10 c - ---- tags [] icon - x 1",
        "  notes:notes \"SSID: home-net\\nPassphrase: lorem ipsum dolor\" D m +10 prior [] icon - x 0",
        "Visa [live] m +22 c - ---- tags [] icon - x 1",
        "  number:text \"4111111111111111\" D m +20 prior [] icon - x 0",
        "  expiry:month_year \"12/29\" D m +21 prior [] icon - x 0",
        "  cvv:password * D m +22 prior [] icon - x 0",
    ]),
    ("v5-from-v1-attach", &[
        "header epoch 0 key absent stamp 1 by 55.. slots 1 unknown 0/0/0/0/0",
        "With attachments [live] m +42 c - ---- tags [] icon - x 1",
        "  notes:notes \"see attached\" D m +40 prior [] icon - x 0",
        "  attachment empty.txt 0 +41 chunks 1",
        "  attachment three-chunks.bin 2097159 +42 chunks 3",
    ]),
    ("v5-from-v1-icon", &[
        "header epoch 0 key absent stamp 1700000000001 by 55.. slots 1 unknown 0/0/0/0/0",
        "Symbol icon [live] m +60 c - ---- tags [\"login\"] icon symbol:key.fill x 0",
        "  username:text \"someone@example.com\" D m +60 prior [] icon - x 0",
        "  password:password * D m +60 prior [] icon - x 0",
        "Logo icon [live] m +60 c - ---- tags [\"login\"] icon logo:github.com x 0",
        "  username:text \"someone@example.com\" D m +60 prior [] icon - x 0",
        "  password:password * D m +60 prior [] icon - x 0",
        "No icon [live] m +60 c - ---- tags [\"login\"] icon - x 0",
        "  username:text \"someone@example.com\" D m +60 prior [] icon - x 0",
        "  password:password * D m +60 prior [] icon - x 0",
    ]),
    ("v5-from-v2-trash-legacy", &[
        "header epoch 0 key absent stamp 1700000000001 by 55.. slots 1 unknown 0/0/0/0/0",
        "Old shell A [deleted -2000000000 trash empty] m -2000000000 c -2000000000 TFGI tags [\"legacy\"] icon - x 0",
        "Old shell B [deleted -1999999000 trash empty] m -1999999000 c -1999999000 TFGI tags [\"legacy\"] icon - x 0",
        "Item 1 🔑 café [live] m -1999998000 c -1999998000 TFGI tags [\"note\", \"work\", \"tag1\"] icon - x 0",
        "  username:text \"user1@example.com\" D m -1999998000 prior [] icon - x 0",
        "  password:password * D m -1999998001 prior [] icon - x 0",
        "  totp:totp * D m -1999998000 prior [] icon - x 0",
        "  url:url \"https://site1.example\" D m -1999998000 prior [] icon - x 0",
        "  notes:notes \"multi\\nline\\nnotes\" D m -1999998000 prior [] icon - x 0",
    ]),
    ("v5-from-v2-field-icon", &[
        "header epoch 0 key absent stamp 1700000000001 by 55.. slots 1 unknown 0/0/0/0/0",
        "Field icons [live] m +100 c +100 TFGI tags [\"login\"] icon - x 0",
        "  username:text \"someone@example.com\" D m +100 prior [] icon key x 0",
        "  password:password * D m +100 prior [] icon - x 0",
        "  notes:notes \"icon written as null\" D m +100 prior [] icon - x 0",
    ]),
    ("v5-from-v3-meta", &[
        "header epoch 0 key absent stamp 1700000000131 by 55.. slots 1 unknown 1/1/1/1/1",
        "Future thing [live] m +31 c - ---- tags [\"future\"] icon - x 2",
        "  future:future-field-kind * D m +30 prior [] icon - x 1",
        "  username:text \"chris@example.com\" D m +31 prior [] icon - x 0",
    ]),
    ("v5-from-v4-basic", &[
        "header epoch 0 key absent stamp 1700000000001 by 55.. slots 1 unknown 0/0/0/0/0",
        "Login with TOTP [live] m +140 c +140 TFGI tags [\"login\"] icon - x 0",
        "  username:text \"chris@example.com\" D m +140 prior [] icon - x 0",
        "  password:password * D m +140 prior [] icon - x 0",
        "  totp:totp * D m +140 prior [] icon - x 0",
        "Plain note [live] m +140 c +140 TFGI tags [\"note\"] icon - x 0",
        "  notes:notes \"nothing special\" D m +140 prior [] icon - x 0",
    ]),
    ("v5-from-v4-epoch", &[
        "header epoch 2 key 2 stamp 1700000000181 by 55.. slots 1 unknown 0/0/0/0/0",
        "After two rotations [live] m +160 c +160 TFGI tags [] icon - x 0",
        "  notes:notes \"still here\" D m +160 prior [] icon - x 0",
    ]),
    ("v5-from-v4-meta", &[
        "header epoch 0 key absent stamp 1700000000001 by 55.. slots 1 unknown 1/1/1/1/1",
        "Future thing [live] m +150 c +150 TFGI tags [\"future\"] icon - x 1",
        "  future:future-field-kind * D m +150 prior [] icon - x 1",
        "  username:text \"chris@example.com\" D m +150 prior [] icon - x 0",
    ]),
    ("v5-twin-base", &[
        "header epoch 0 key absent stamp 1700000000001 by 70.. slots 1 unknown 0/0/0/0/0",
        "Shared login [live] m +307 c +300 TFGI tags [\"login\"] icon - x 0",
        "  username:text \"chris@example.com\" D m +300 prior [] icon - x 0",
        "  password:password * D m +303 prior [] icon - x 0",
        "  pin:pin * D m +304 prior [] icon - x 0",
        "  history pin D +304",
        "  history password D +303",
        "  history password D +302",
        "  removed_history [+301]",
        "  removed_fields [+306]",
        "  attachment receipt.pdf 1234 +307 chunks 1",
        "Shared note [live] m +300 c +300 TFGI tags [] icon - x 0",
        "  notes:notes \"first draft\" D m +300 prior [] icon - x 0",
        "Trashed at 4 [deleted +308 trash full] m +308 c +300 TFGI tags [] icon - x 0",
        "  pin:pin * D m +300 prior [] icon - x 0",
        "Spare login [live] m +300 c +300 TFGI tags [] icon - x 0",
        "  email:email \"spare@example.com\" D m +300 prior [] icon - x 0",
    ]),
    ("v5-twin-a", &[
        "header epoch 0 key absent stamp 1700000000001 by 7a.. slots 1 unknown 0/0/0/0/0",
        "Shared login [live] m +322 c +300 TFGI tags [\"login\"] icon - x 0",
        "  username:text \"chris@example.com\" D m +300 prior [] icon - x 0",
        "  password:password * R m +321 prior [D+303] icon - x 0",
        "  pin:pin * D m +304 prior [] icon - x 0",
        "  history password D +321",
        "  history pin D +304",
        "  history password D +303",
        "  removed_history [+301]",
        "  removed_history_ids [D+322,D+322]",
        "  removed_fields [+306]",
        "  attachment receipt.pdf 1234 +307 chunks 1",
        "Shared note [live] m +300 c +300 TFGI tags [] icon - x 0",
        "  notes:notes \"first draft\" D m +300 prior [] icon - x 0",
        "Trashed at 4 [deleted +308 trash full] m +308 c +300 TFGI tags [] icon - x 0",
        "  pin:pin * D m +300 prior [] icon - x 0",
        "Spare login [live] m +300 c +300 TFGI tags [] icon - x 0",
        "  email:email \"spare@example.com\" D m +300 prior [] icon - x 0",
        "Made on A [live] m +324 c +323 TFGI tags [] icon - x 0",
        "  password:password * R m +324 prior [R+323] icon - x 0",
        "  history password R +324",
    ]),
    ("v5-twin-b", &[
        "header epoch 0 key absent stamp 1700000000001 by 7b.. slots 1 unknown 0/0/0/0/0",
        "Shared login [live] m +325 c +300 TFGI tags [\"login\"] icon - x 0",
        "  username:text \"chris@example.com\" D m +300 prior [] icon - x 0",
        "  password:password * R m +325 prior [D+303] icon - x 0",
        "  pin:pin * D m +304 prior [] icon - x 0",
        "  history password D +325",
        "  history pin D +304",
        "  history password D +303",
        "  history password D +302",
        "  removed_history [+301]",
        "  removed_fields [+306]",
        "  attachment receipt.pdf 1234 +307 chunks 1",
        "Shared note [live] m +326 c +300 TFGI tags [] icon - x 0",
        "  notes:notes \"edited on B\" R m +326 prior [D+300] icon - x 0",
        "Trashed at 4 [deleted +308 trash full] m +308 c +300 TFGI tags [] icon - x 0",
        "  pin:pin * D m +300 prior [] icon - x 0",
        "Spare login [deleted +327 trash full] m +327 c +300 TFGI tags [] icon - x 0",
        "  email:email \"spare@example.com\" D m +300 prior [] icon - x 0",
    ]),
    ("v5-rich", &[
        "header epoch 0 key absent stamp 1001 by 00.. slots 1 unknown 0/0/0/0/0",
        "trashed [deleted -1699999996000 trash full] m -1699999996000 c -1699999999000 TFGI tags [] icon - x 0",
        "  pin:pin * D m -1699999999000 prior [] icon - x 0",
        "login [live] m -1699999997000 c -1699999999000 TFGI tags [] icon - x 0",
        "  password:password * D m -1699999997998 prior [] icon - x 0",
        "  user:text \"u\" D m -1699999999000 prior [] icon - x 0",
        "  history password D -1699999997998",
        "  history password D -1699999997999",
        "  removed_history [-1699999998000]",
        "stripped [deleted -1699999996000 out empty] m -1699999995000 c -1699999999000 TFGI tags [] icon - x 0",
    ]),
    ("v5-fleet", &[
        "header epoch 0 key absent stamp 2 by 00.. slots 1 unknown 0/0/0/0/0",
        "item [live] m -1699999997999 c -1699999999000 TFGI tags [] icon - x 0",
        "  f:password * D m -1699999998000 prior [] icon - x 0",
        "  pin:pin * D m -1699999997999 prior [] icon - x 0",
        "  user:text \"a\" D m -1699999999000 prior [] icon - x 0",
        "  history pin D -1699999997999",
        "  history f D -1699999998000",
        "item [live] m -1699999997000 c -1699999999000 TFGI tags [] icon - x 0",
        "  f:password * D m -1699999997998 prior [] icon - x 0",
        "  pin:pin * D m -1699999997997 prior [] icon - x 0",
        "  user:text \"a\" D m -1699999999000 prior [] icon - x 0",
        "  history pin D -1699999997997",
        "  history f D -1699999997998",
        "  history pin D -1699999997999",
        "  removed_history [-1699999998000]",
        "item [deleted -1699999996000 trash full] m -1699999996000 c -1699999999000 TFGI tags [] icon - x 0",
        "  f:password * D m -1699999997996 prior [] icon - x 0",
        "  pin:pin * D m -1699999997995 prior [] icon - x 0",
        "  user:text \"a\" D m -1699999999000 prior [] icon - x 0",
        "  history pin D -1699999997995",
        "  history f D -1699999997996",
        "  history pin D -1699999997997",
        "  history f D -1699999997998",
        "  history pin D -1699999997999",
        "  history f D -1699999998000",
    ]),
    // 2026-12-23: `v5-basic`'s items under a header a key holder wrote without the stamp,
    // with an enclave slot added (`tests/unstamped_v5.rs`).
    ("v5-unstamped", &[
        "header epoch 0 key absent stamp - by - slots 2 unknown 0/0/0/0/0",
        "Login with TOTP [live] m +201 c +200 TFGI tags [\"login\"] icon - x 0",
        "  username:text \"chris@example.com\" R m +200 prior [] icon - x 0",
        "  password:password * R m +201 prior [R+200] icon - x 0",
        "  totp:totp * R m +200 prior [] icon - x 0",
        "  history password R +201",
        "Plain note [live] m +204 c +200 TFGI tags [\"note\"] icon - x 0",
        "  notes:notes \"nothing special\" R m +200 prior [] icon - x 0",
        "  attachment kept.txt 5 +202 chunks 1",
        "  removed_attachments 1",
    ]),
];

#[test]
fn each_file_parses_unlocks_at_5_and_holds_what_its_past_left() {
    assert_eq!(EXPECTED.map(|(name, _)| name), NAMES);
    for (name, expected) in EXPECTED {
        let (bytes, vault) = open(name);
        assert_eq!(summary(&bytes, &vault), expected, "{name}");
    }
}

/// Concealed values, only those the tests of the source fixtures already compare with
/// public test data: `(file, item, field, value)`.
const CONCEALED: [(&str, &str, &str, &str); 9] = [
    (
        "v5-from-v1-basic",
        "GitHub",
        "password",
        "hunter2-but-longer",
    ),
    (
        "v5-from-v1-basic",
        "GitHub",
        "totp",
        "otpauth://totp/GitHub:chris?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
    ),
    ("v5-from-v1-basic", "Visa", "cvv", "123"),
    ("v5-from-v1-icon", "Symbol icon", "password", "hunter2"),
    ("v5-from-v1-icon", "Logo icon", "password", "hunter2"),
    ("v5-from-v4-basic", "Login with TOTP", "password", "hunter2"),
    (
        "v5-from-v4-basic",
        "Login with TOTP",
        "totp",
        "otpauth://totp/Example:chris?secret=JBSWY3DPEHPK3PXP&issuer=Example",
    ),
    ("v5-from-v3-meta", "Future thing", "future", "future-value"),
    ("v5-from-v4-meta", "Future thing", "future", "future-value"),
];

#[test]
fn concealed_values_the_sources_pinned_are_unchanged() {
    for (name, title, field, value) in CONCEALED {
        let (_, vault) = open(name);
        let item = vault.items().find(|i| i.title == title).unwrap();
        let f = item.fields.iter().find(|f| f.name == field).unwrap();
        assert!(f.kind.is_sensitive(), "{name}: {title}/{field}");
        assert!(
            f.value.expose_secret() == value,
            "{name}: value of {title}/{field}"
        );
    }
}

/// The shapes only a past below format 5 leaves in a file at 5. Each must occur in at least
/// one file of the set, so the files keep covering them once nothing can write them.
const SHAPES: [&str; 11] = [
    "attachment",
    "derived history id",
    "field icon",
    "item icon",
    "key epoch 0 with the key absent",
    "legacy removed_history",
    "legacy tombstone",
    "never-stamped header",
    "non-zero key epoch",
    "random history id",
    "unset per-attribute stamp",
];

#[test]
fn every_shape_of_an_upgraded_past_occurs_in_the_set() {
    let mut seen = std::collections::BTreeSet::new();
    for name in NAMES {
        let (bytes, vault) = open(name);
        let h = vault.header();
        // Not producible by this build: a header at 5 WITHOUT `slots_modified_at` /
        // `slots_device_id`. The upgrade stamps the header (one past its stamp, 1 when it had
        // none) and a save stamps a never-stamped one. The reader accepts it all the same
        // and only a key holder can write it (2026-12-23): `v5-unstamped` is that file,
        // `tests/unstamped_v5.rs`. Both keys or neither.
        assert_eq!(
            h.slots_modified_at.is_some(),
            h.slots_device_id.is_some(),
            "{name}"
        );
        if h.slots_modified_at.is_none() {
            seen.insert("never-stamped header");
        }
        if h.key_epoch == 0 && entry(&raw_header(&bytes), "key_epoch").is_none() {
            seen.insert("key epoch 0 with the key absent");
        }
        if h.key_epoch > 0 {
            seen.insert("non-zero key epoch");
        }
        for item in vault.items_including_deleted() {
            for e in &item.history {
                seen.insert(match e.rev.as_ref().map(is_derived) {
                    Some(true) => "derived history id",
                    Some(false) => "random history id",
                    None => panic!("{name}: an entry without an id"),
                });
            }
            if !item.removed_history.is_empty() {
                seen.insert("legacy removed_history");
            }
            let stamps = [
                item.title_modified_at,
                item.favorite_modified_at,
                item.tags_modified_at,
                item.icon_modified_at,
            ];
            if stamps.contains(&None) {
                seen.insert("unset per-attribute stamp");
            }
            let legacy = item.deleted_at == Some(item.modified_at) && !item.has_content();
            if legacy && item.is_trashed() {
                seen.insert("legacy tombstone");
            }
            if !item.attachments.is_empty() {
                seen.insert("attachment");
            }
            if item.icon.is_some() {
                seen.insert("item icon");
            }
            if item.fields.iter().any(|f| f.icon_name().is_some()) {
                seen.insert("field icon");
            }
        }
    }
    assert_eq!(seen.into_iter().collect::<Vec<_>>(), SHAPES);
}

fn item(vault: &UnlockedVault, title: &str) -> Item {
    vault
        .items_including_deleted()
        .find(|i| i.title == title)
        .unwrap()
        .clone()
}

fn password(item: &Item) -> &Field {
    item.fields.iter().find(|f| f.name == "password").unwrap()
}

/// The twins were upgraded apart from one format 4 file: whatever both still hold from it
/// carries the same derived id in both, and each one's new password descends from the
/// password they shared. Values are compared with each other, never with a literal.
#[test]
fn the_twins_agree_on_every_id_derived_from_their_common_past() {
    let (_, base) = open("v5-twin-base");
    let shared = password(&item(&base, "Shared login")).clone();
    let mut news = vec![];
    for name in ["v5-twin-a", "v5-twin-b"] {
        let (_, twin) = open(name);
        for old in base.items_including_deleted() {
            let new = item(&twin, &old.title);
            for f in &old.fields {
                let g = new.field_by_id(f.id).unwrap();
                let same = g.value.expose_secret() == f.value.expose_secret();
                assert!(!same || g.rev == f.rev, "{name}: id of {}", f.name);
            }
            for e in &old.history {
                let kept = new.history.iter().find(|k| {
                    (k.replaced_at, k.field_id) == (e.replaced_at, e.field_id)
                        && k.value.expose_secret() == e.value.expose_secret()
                });
                assert!(kept.is_none_or(|k| k.rev == e.rev), "{name}: entry id");
            }
        }
        // The shared password was replaced: its id is the new value's whole lineage and
        // the id of the entry that keeps it.
        let login = item(&twin, "Shared login");
        let now = password(&login);
        assert!(now.rev != shared.rev && now.value.expose_secret() != shared.value.expose_secret());
        assert!(now.prior.len() == 1 && Some(&now.prior[0].0) == shared.rev.as_ref());
        assert_eq!(now.prior[0].1, shared.modified_at);
        let kept = login
            .history
            .iter()
            .find(|e| e.replaced_at == now.modified_at)
            .unwrap();
        assert!(
            kept.rev == shared.rev && kept.value.expose_secret() == shared.value.expose_secret()
        );
        news.push(now.value.expose_secret().clone());
    }
    assert!(news[0] != news[1], "the twins hold different passwords");

    // A deleted the record of the base's oldest kept password entry: gone by value, and the
    // record's own id is one of A's two markers.
    let (_, a) = open("v5-twin-a");
    let login = item(&a, "Shared login");
    let old = item(&base, "Shared login");
    let oldest = old.history.iter().min_by_key(|e| e.replaced_at).unwrap();
    let value = oldest.value.expose_secret();
    assert!(
        login
            .history
            .iter()
            .all(|e| e.value.expose_secret() != value)
    );
    let marks: Vec<_> = login.removed_history_ids.iter().map(|m| &m.rev).collect();
    assert!(marks.len() == 2 && oldest.rev.as_ref().is_some_and(|r| marks.contains(&r)));
}
