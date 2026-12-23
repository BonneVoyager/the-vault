//! Items that come from outside into a vault at format 5 (2026-12-19): a CSV and a 1PUX
//! import, an export read back, a copy of a stored item under a new id. The importers build
//! plain `Item`s and know no vault; every one of these enters through `insert`, whose write
//! rule gives the ids (design §4 "Writes"). In-crate, because a vault at 5 exists only
//! here. An id is compared, never printed.

use std::collections::BTreeSet;
use std::io::Write;

use secrecy::ExposeSecret;
use serde_json::json;

use super::format5_tests::{state, titled};
use super::write5_tests::{check, five, fresh};
use super::*;
use crate::format::{VALUE_ID_VERSION as V5, encode_item_plain_for};
use crate::item::{Field, Rev};
use crate::{CsvMapping, export_csv, import_1pux, import_csv};

const CSV: &str = "title,username,password,url,notes,totp\n\
    Mail,alice,pw1,https://mail.example,first note,\n\
    Bank,bob,pw2,,,otpauth://totp/x?secret=ABC\n";

/// A 1PUX archive of one login with three old passwords (times in seconds) and a section
/// field.
fn pux() -> Vec<u8> {
    let old = |n: u64| json!({"value": format!("old{n}"), "time": n});
    let item = json!({
        "uuid": "a", "favIndex": 0, "createdAt": 1, "updatedAt": 2, "state": "active",
        "categoryUuid": "001",
        "details": {
            "loginFields": [
                {"value": "carol", "name": "u", "fieldType": "T", "designation": "username"},
                {"value": "pw3", "name": "p", "fieldType": "P", "designation": "password"}
            ],
            "sections": [{"title": "Extra", "fields": [
                {"title": "pin", "id": "c", "value": {"concealed": "4321"}}
            ]}],
            "passwordHistory": [old(1), old(2), old(3)]
        },
        "overview": {"title": "Shop", "url": "https://shop.example", "tags": ["t"]}
    });
    let data = json!({"accounts": [{"vaults": [{"attrs": {}, "items": [item]}]}]});
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let options = zip::write::SimpleFileOptions::default();
    for (name, bytes) in [
        ("export.attributes", "{}".to_owned()),
        ("export.data", data.to_string()),
    ] {
        zip.start_file(name, options).unwrap();
        zip.write_all(bytes.as_bytes()).unwrap();
    }
    zip.finish().unwrap().into_inner()
}

/// Both samples as the importers build them at `now`.
fn imported(now: Millis) -> Vec<Item> {
    let device = Uuid::from_u128(0xD);
    let mut items = import_csv(CSV.as_bytes(), &CsvMapping::default(), device, now).unwrap();
    items.extend(import_1pux(&pux(), device, now).unwrap());
    assert!(items.len() == 3 && items.iter().all(lineage::has_no_ids));
    items
}

/// Every value id and entry id held under the items `ids`.
fn revs(v: &UnlockedVault, ids: &[Uuid]) -> Vec<Rev> {
    let of = |id: &Uuid| {
        let item = &v.items[id];
        let fields = item.fields.iter().map(|f| f.rev.clone().unwrap());
        fields.chain(item.history.iter().map(|h| h.rev.clone().unwrap()))
    };
    ids.iter().flat_map(of).collect()
}

fn distinct(revs: &[Rev]) -> bool {
    revs.iter().collect::<BTreeSet<_>>().len() == revs.len()
}

fn held<T>(result: Result<T, VaultError>) -> bool {
    matches!(result, Err(VaultError::Malformed(m)) if m.contains("is already in the vault"))
}

// Package 4d (2026-12-22): the two tests above at 5 alone. What they compared with the
// vault at 4 is written out as measured on 2026-12-22 with the comparison in place.

/// [`an_import_at_5_gets_every_id_from_the_insert_and_a_second_one_adds_as_at_4`] without
/// the vault at 4: the size of the save is the measured one (2,084 bytes at 4, plus 21
/// bytes for each of the 14 ids), and each stored item is the importer's item to the byte
/// at 5 once the ids the insert gave are copied in and its attributes stamped at the
/// insert's clock (which the vault at 4 was held to by comparing its stored items).
#[test]
fn at_5_an_import_gets_every_id_from_the_insert_and_a_second_one_adds() {
    let (mut v, ..) = five();
    let items = imported(20_000);
    let measured = v.serialized_len_with(&items, 20_000).unwrap();
    let grown = |v: &UnlockedVault, by: usize| by - v.serialized_len();
    assert_eq!(grown(&v, measured), 2_084 + 21 * (11 + 3));
    let ids: Vec<Uuid> = items.iter().map(|i| v.insert(i.clone(), 20_000)).collect();
    assert_eq!(v.serialize().len(), measured);
    for item in ids.iter().map(|id| &v.items[id]) {
        assert!(!item.fields.is_empty() && item.removed_history_ids.is_empty());
        let new = |f: &Field| fresh(&f.rev) && f.prior.is_empty();
        assert!(item.fields.iter().all(new));
        let free = |h: &HistoryEntry| fresh(&h.rev) && h.field_id.is_none();
        assert!(item.history.iter().all(free));
    }
    let shop = titled(&v, "Shop");
    let entry = |h: &HistoryEntry| (h.value.expose_secret().clone(), h.replaced_at);
    let entries: Vec<_> = shop.history.iter().map(entry).collect();
    let want =
        [("old3", 3_000), ("old2", 2_000), ("old1", 1_000)].map(|(v, at)| (v.to_owned(), at));
    assert!(entries == want && shop.fields.len() == 4);
    let all: Vec<Uuid> = v.items.keys().copied().collect();
    assert!(distinct(&revs(&v, &ids)) && distinct(&revs(&v, &all)));
    let back = check(&v);
    assert!(revs(&back, &ids) == revs(&v, &ids));
    for item in &items {
        let stored = &v.items[&item.id];
        let mut expected = item.clone();
        assert!(expected.fields.len() == stored.fields.len());
        for (f, s) in expected.fields.iter_mut().zip(&stored.fields) {
            (f.rev, f.prior) = (s.rev.clone(), s.prior.clone());
        }
        assert!(expected.history.len() == stored.history.len());
        for (h, s) in expected.history.iter_mut().zip(&stored.history) {
            h.rev = s.rev.clone();
        }
        // The insert stamps the attributes at its clock, at 4 as at 5.
        let e = &mut expected;
        let at = Some(20_000);
        (e.title_modified_at, e.favorite_modified_at) = (at, at);
        (e.tags_modified_at, e.icon_modified_at) = (at, at);
        assert!(*encode_item_plain_for(V5, &expected) == *encode_item_plain_for(V5, stored));
    }
    let again = imported(21_000);
    let more: Vec<Uuid> = again.into_iter().map(|i| v.insert(i, 21_000)).collect();
    let both = [ids.clone(), more].concat();
    assert!(v.items().count() == 7 && distinct(&revs(&v, &both)));
    check(&v);
    let was = state(&v);
    assert!(held(v.serialized_len_with(&items, 22_000)));
    assert!(held(v.try_insert(items[0].clone(), 22_000)) && state(&v) == was);
}

/// [`an_export_holds_no_id_and_its_import_or_a_copy_of_an_item_starts_new_lineages`]
/// without the vault at 4: the export is the text the export of that vault at 4 was.
#[test]
fn at_5_an_export_holds_no_id_and_its_import_or_a_copy_of_an_item_starts_new_lineages() {
    let (mut v, login, ..) = five();
    let csv = export_csv(&v);
    assert!(*csv.0 == *b"title,username,password,url,notes,totp\nlogin,,p3,,,\n");
    let known = revs(&v, &[login]);
    let read = import_csv(&csv.0, &CsvMapping::default(), v.device_id, 20_000).unwrap();
    assert!(read.len() == 1 && read[0].title == "login" && read[0].id != login);
    let twin = v.insert(read[0].clone(), 20_000);
    v.remove_history_entry(login, 2_001, 21_000).unwrap();
    let source = v.items[&login].clone();
    assert!(!source.removed_history_ids.is_empty() && source.history.len() == 1);
    let copy = v.insert(
        Item {
            id: Uuid::new_v4(),
            ..source.clone()
        },
        22_000,
    );
    let held = &v.items[&copy];
    assert!(held.removed_history_ids.is_empty() && held.removed_history.is_empty());
    assert!(held.history.len() == 1 && held.history[0].value.expose_secret() == "p2");
    let new = |f: &Field| fresh(&f.rev) && f.prior.is_empty();
    assert!(held.fields.iter().all(new) && held.history.iter().all(|h| fresh(&h.rev)));
    let ours = revs(&v, &[twin, copy]);
    assert!(distinct(&ours) && !ours.iter().any(|rev| known.contains(rev)));
    assert!(v.items[&login].modified_at == 21_000 && revs(&v, &[login]).len() == 3);
    check(&v);
}
