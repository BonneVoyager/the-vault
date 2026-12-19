//! Format 5 at the vault level: the upgrade of every older version and a file at 5 written
//! and read back (the mutators at 5: `write5_tests`, `mutators5_tests`). In-crate, because
//! the tests read ids and the normal form, which the public API does not show.

use secrecy::{ExposeSecret, SecretString, SecretVec};

use super::merge5_tests::identical;
use super::*;
use crate::format::{VALUE_ID_VERSION as V5, encode_item_plain, encode_item_plain_for};
use crate::item::{Field, FieldKind, HistoryTombstone, Rev};
use crate::kdf::KdfParams;

macro_rules! fixtures {
    ($($name:literal),*) => {
        [$(($name, include_bytes!(concat!("../../tests/fixtures/", $name, ".vault")) as &[u8])),*]
    };
}

/// Every committed file below 5: versions 1 to 4, with attachments, unknown keys, icons,
/// field icons, a history with field ids, removed fields, a legacy tombstone, a rotated
/// key, never-stamped and stamped headers, and two empty ones.
pub(super) const FIXTURES: [(&str, &[u8]); 17] = fixtures![
    "v1-basic",
    "v1-attach",
    "v1-empty",
    "v1-forward",
    "v1-icon",
    "v1-meta",
    "v1-stamped",
    "v2-basic",
    "v2-field-icon",
    "v2-meta",
    "v2-trash-legacy",
    "v3-basic",
    "v3-meta",
    "v4-basic",
    "v4-meta",
    "v4-epoch",
    "v4-empty"
];

pub(super) fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".into())
}

pub(super) fn secret(s: &str) -> SecretString {
    SecretString::new(s.into())
}

/// A new, empty vault at format 4, as `create` made one until the bump. Nothing in
/// production creates below `FORMAT_VERSION` or moves a vault down, so the test relabels
/// an empty vault at 5 by hand: the version, and the password slot wrapped again under the
/// AAD of 4 (fresh nonce). With no item there is nothing else that differs.
pub(super) fn create_four(device: Uuid) -> UnlockedVault {
    let mut v = UnlockedVault::create(&pw(), KdfParams::for_tests(), device);
    let kek = crypto::derive_kek(&pw(), &v.header.kdf).unwrap();
    let vault_id = v.header.vault_id;
    v.header.format_version = 4;
    for slot in v.header.slots.iter_mut().filter_map(Slot::as_key_mut) {
        slot.nonce = crypto::random_nonce();
        let aad = slot_aad(4, vault_id, slot.id, &slot.kind);
        slot.wrapped_key = crypto::wrap_key(&kek, &slot.nonce, &aad, &v.keys.vault_key);
    }
    v
}

/// Unlock `bytes` by password, as device `0xD`.
pub(super) fn open(bytes: &[u8]) -> UnlockedVault {
    let file = VaultFile::parse(bytes).unwrap();
    let mut vault = LockedVault { file }.unlock(&pw()).unwrap();
    vault.set_device_id(Uuid::from_u128(0xD));
    vault
}

pub(super) fn upgraded(bytes: &[u8], now: Millis) -> UnlockedVault {
    let mut vault = open(bytes);
    vault.upgrade_format(&pw(), now).unwrap();
    vault
}

pub(super) type State = (Vec<u8>, Vec<(Uuid, Millis, Vec<u8>)>, usize);

/// Everything a save writes except its nonces: the header, each item's stamp and payload
/// at the vault's version, and how many plaintext unknown keys ride along.
pub(super) fn state(v: &UnlockedVault) -> State {
    let payload = |i: &Item| encode_item_plain_for(v.header.format_version, i).to_vec();
    let items = v.items.values().map(|i| (i.id, i.modified_at, payload(i)));
    let keys = v.record_extras.len() + v.manifest_extras.len();
    (v.header.to_bytes(), items.collect(), keys)
}

/// What an upgrade to 5 must leave alone: each item's stamp and its format 4 payload (every
/// value, name, kind and stamp inside; no id), with the history in one fixed order, since
/// format 5 orders it by `(replaced_at, rev)`.
fn content(v: &UnlockedVault) -> Vec<(Uuid, Millis, Vec<u8>)> {
    let fixed = |i: &Item| {
        let mut i = i.clone();
        let key = |h: &HistoryEntry| (h.replaced_at, h.value.expose_secret().clone(), h.field_id);
        i.history.sort_by_key(key);
        (i.id, i.modified_at, encode_item_plain(&i).to_vec())
    };
    v.items.values().map(fixed).collect()
}

/// A format 4 vault holding what format 5 has rules for: a password set four times with one
/// history entry deleted (a legacy stamp), an item in the trash and a stripped shell.
pub(super) fn rich() -> Vec<u8> {
    let mut v = create_four(Uuid::from_u128(0xD));
    let mut login = Item::new("login", Uuid::nil(), 1_000);
    let field = |name: &str, kind, value| Field::new(name, kind, secret(value), 1_000);
    login.fields = vec![
        field("password", FieldKind::Password, "p0"),
        field("user", FieldKind::Text, "u"),
    ];
    let id = v.insert(login, 1_000);
    v.add_enclave_slot(&SecretVec::new(vec![7u8; 32]), 1_000);
    for (now, value) in [(2_000, "p1"), (2_001, "p2"), (2_002, "p3")] {
        v.set_field_named(id, "password", secret(value), now)
            .unwrap();
    }
    let oldest = v.get(id).unwrap().history.last().unwrap().replaced_at;
    v.remove_history_entry(id, oldest, 3_000).unwrap();
    for title in ["trashed", "stripped"] {
        let mut item = Item::new(title, Uuid::nil(), 1_000);
        item.fields.push(field("pin", FieldKind::Pin, "1234"));
        let id = v.insert(item, 1_000);
        v.delete(id, 4_000).unwrap();
        if title == "stripped" {
            v.delete_permanently(id, 5_000).unwrap();
        }
    }
    v.serialize()
}

pub(super) fn titled<'a>(v: &'a UnlockedVault, title: &str) -> &'a Item {
    v.items.values().find(|i| i.title == title).unwrap()
}

#[test]
fn every_version_upgrades_to_5_restamps_nothing_and_reads_back() {
    let rich = rich();
    for (name, bytes) in FIXTURES.into_iter().chain([("rich", &rich[..])]) {
        let old = open(bytes);
        let new = upgraded(bytes, 9_000_000_000_000);
        assert_eq!(new.header.format_version, V5, "{name}");
        assert!(
            new.items.values().all(lineage::has_ids),
            "{name}: an id is missing"
        );
        assert!(
            content(&new) == content(&old),
            "{name}: content or a stamp changed"
        );
        let password_only = |s: &Slot| s.is_key_of(SlotKind::Password);
        assert!(new.header.slots.iter().all(password_only), "{name}");
        // The built vault enrolled an enclave slot; the upgrade dropped it.
        assert!(name != "rich" || !old.header.slots.iter().all(password_only));
        assert_eq!(new.header.key_epoch, old.header.key_epoch, "{name}");

        // Written, it is a format 5 file: the prefix says so, the public reader opens it to
        // the same vault, its length was known beforehand, and the same bytes labelled
        // one version further are refused as newer.
        let saved = new.serialize();
        assert_eq!(saved.len(), new.serialized_len(), "{name}");
        assert_eq!(
            (&saved[4..6], FORMAT_VERSION),
            (&[0u8, 5][..], V5),
            "{name}"
        );
        assert!(state(&open(&saved)) == state(&new), "{name}: read back");
        // The length of a save with one more item is exact at 5 too.
        let mut extra = Item::new("extra", Uuid::nil(), 1);
        extra
            .fields
            .push(Field::new("pin", FieldKind::Pin, secret("0000"), 1));
        let predicted = new.serialized_len_with(std::slice::from_ref(&extra), 7);
        let mut with = open(&saved);
        with.insert(extra, 7);
        assert_eq!(predicted, Ok(with.serialize().len()), "{name}");

        // 5 is in every AAD: the same bytes labelled 4 open nothing, by password or by
        // key, and the source file labelled 5 opens nothing either.
        let relabel = |bytes: &[u8], version: u16| {
            let mut bytes = bytes.to_vec();
            bytes[4..6].copy_from_slice(&version.to_be_bytes());
            VaultFile::parse(&bytes).map(|file| LockedVault { file })
        };
        let newer = relabel(&saved, V5 + 1).map(|_| ());
        assert_eq!(newer, Err(VaultError::UnsupportedVersion(V5 + 1)), "{name}");
        let wrong = Err(VaultError::WrongPassword);
        let by_password = |l: LockedVault| l.unlock(&pw()).map(|_| ());
        assert_eq!(relabel(&saved, 4).and_then(by_password), wrong, "{name}");
        if old.header.format_version == 4 {
            assert_eq!(relabel(bytes, V5).and_then(by_password), wrong, "{name}");
        }
        #[cfg(feature = "sync")]
        {
            let key = new.export_vault_key();
            let by_key = |l: LockedVault| l.unlock_with_key(&key, Uuid::from_u128(0xD));
            let opened = relabel(&saved, V5).and_then(by_key).unwrap();
            assert!(state(&opened) == state(&new), "{name}: by key");
            assert_eq!(
                relabel(&saved, 4).and_then(by_key).map(|_| ()),
                wrong,
                "{name}"
            );
        }
    }
}

/// Ids a caller carried into a vault below 5 are not its state: the file never held them.
/// The session and its own saved file upgrade to the same items (design §6).
#[test]
fn a_session_holding_carried_ids_upgrades_like_its_saved_file() {
    let mut session = create_four(Uuid::from_u128(0xD));
    let mut item = Item::new("carried", Uuid::nil(), 1_000);
    let mut field = Field::new("pin", FieldKind::Pin, secret("1234"), 1_000);
    (field.rev, field.prior) = (Some(Rev::random()), vec![(Rev::random(), 900)]);
    let mut entry = HistoryEntry::new(secret("0000"), 900, Some(field.id));
    entry.rev = Some(Rev::random());
    let marker = |removed_at| HistoryTombstone {
        rev: Rev::random(),
        removed_at,
    };
    (item.fields, item.history, item.removed_history_ids) =
        (vec![field], vec![entry], vec![marker(950)]);
    session.insert(item, 1_000);
    let file = upgraded(&session.serialize(), 5_000);
    session.upgrade_format(&pw(), 6_000).unwrap();
    assert!(state(&session).1 == state(&file).1);
    let item = titled(&session, "carried");
    assert!(item.fields[0].rev.as_ref().is_some_and(Rev::is_derived));
    assert!(item.fields[0].prior.is_empty() && item.removed_history_ids.is_empty());
}

/// A vault at 4 with one item holding a PIN and one record, saved, and then the same
/// session with a `rev`, a `prior` pair, an entry id and an id marker planted straight
/// into `items`, past `insert` (which strips them): the state no file at 4 can hold.
fn planted_at_4() -> (UnlockedVault, Vec<u8>, Uuid) {
    let mut session = create_four(Uuid::from_u128(0xD));
    let mut item = Item::new("planted", Uuid::nil(), 1_000);
    item.fields
        .push(Field::new("pin", FieldKind::Pin, secret("1234"), 1_000));
    let field = item.fields[0].id;
    item.history
        .push(HistoryEntry::new(secret("0000"), 900, Some(field)));
    let id = session.insert(item, 1_000);
    let clean = session.serialize();
    let item = session.items.get_mut(&id).unwrap();
    let field = &mut item.fields[0];
    (field.rev, field.prior) = (Some(Rev::random()), vec![(Rev::random(), 900)]);
    item.history[0].rev = Some(Rev::random());
    let rev = Rev::random();
    item.removed_history_ids = vec![HistoryTombstone {
        rev,
        removed_at: 950,
    }];
    (session, clean, id)
}

/// The planted ids are gone and the derived ones are in their place.
fn derived_only(item: &Item) -> bool {
    let field = &item.fields[0];
    let entry = &item.history[0];
    field.rev == Some(Rev::for_value(field.id, "1234"))
        && field.prior.is_empty()
        && entry.rev.as_ref().is_some_and(Rev::is_derived)
        && item.removed_history_ids.is_empty()
}

/// Review N1 (mutant M06 at `enter_version`, `lineage::forget_ids`): `upgrade_format`
/// drops ids planted directly in a vault below 5 before it derives, so the session
/// upgrades to exactly the items its own saved file upgrades to (design §6: two upgrades
/// of one state are equal).
#[test]
fn ids_planted_in_items_below_5_are_forgotten_by_the_upgrade() {
    let (mut session, clean, id) = planted_at_4();
    session.upgrade_format(&pw(), 6_000).unwrap();
    assert!(state(&session).1 == state(&upgraded(&clean, 5_000)).1);
    assert!(derived_only(&session.items[&id]));
}

/// Review N1, the same through an adoption: a vault below 5 that takes a version 5 peer's
/// header enters 5 by the same conversion, so planted ids are dropped there too and the
/// merge ends where the clean session's merge ends, with nothing restamped.
#[test]
fn ids_planted_in_items_below_5_are_forgotten_by_an_adoption_by_merge() {
    let (mut session, clean, id) = planted_at_4();
    let peer = upgraded(&clean, 5_000);
    let mut plain = open(&clean);
    let report = session.merge_from(&peer).unwrap();
    plain.merge_from(&peer).unwrap();
    assert!(report.header_updated && session.header.format_version == V5);
    assert!(state(&session).1 == state(&plain).1 && state(&plain).1 == state(&peer).1);
    assert!(derived_only(&session.items[&id]));
}

/// Review N1 (mutant M33, the `below_5` clause of `remove_history_entry_by_rev`): below 5
/// the rev-keyed delete knows no entry, even one carrying a planted id, and changes
/// nothing (no format 5 marker in a vault at 4).
#[test]
fn the_rev_keyed_delete_below_5_refuses_an_entry_with_a_planted_id() {
    let (mut session, _, id) = planted_at_4();
    let rev = session.items[&id].history[0].rev.clone().unwrap();
    let before = session.items[&id].clone();
    let err = session.remove_history_entry_by_rev(id, &rev, 5_000);
    assert!(matches!(err, Err(VaultError::Malformed(m)) if m.contains("unknown history entry")));
    let after = &session.items[&id];
    assert!(after.history.len() == 1 && after.removed_history_ids.len() == 1);
    assert!(after.modified_at == before.modified_at && identical(after, &before));
}

#[test]
fn two_upgrades_of_one_state_hold_the_same_items() {
    let bytes = rich();
    let (a, b) = (upgraded(&bytes, 10_000), upgraded(&bytes, 99_000));
    assert!(state(&a).1 == state(&b).1);
    // The ids are the derived ones, from the stamps as stored; the legacy stamp stays.
    let (old, new) = (open(&bytes), titled(&a, "login"));
    let (password, stamps) = (&new.fields[0], &titled(&old, "login").removed_history);
    assert!(password.rev == Some(Rev::for_value(password.id, "p3")) && password.prior.is_empty());
    assert!(new.removed_history == *stamps && stamps.len() == 1 && new.history.len() == 2);
    for h in &new.history {
        let derived = Rev::for_entry(password.id, h.replaced_at, h.value.expose_secret());
        assert!(h.rev == Some(derived) && h.field_id == Some(password.id));
    }
}

/// A format 4 vault that never held an item upgrades to an empty vault at 5 that saves,
/// reads back and takes a first insert, which gets its ids from the insert.
#[test]
fn the_empty_format_4_fixture_upgrades_to_an_empty_5_and_takes_a_first_insert() {
    let bytes = FIXTURES.iter().find(|f| f.0 == "v4-empty").unwrap().1;
    let old = open(bytes);
    assert!(old.header.format_version == 4 && old.items.is_empty());
    let mut five = upgraded(bytes, 9_000_000_000_000);
    assert!(five.header.format_version == V5 && five.items.is_empty());
    assert_eq!(five.header.key_epoch, old.header.key_epoch);
    let saved = five.serialize();
    assert_eq!(&saved[4..6], &V5.to_be_bytes());
    assert!(open(&saved).items.is_empty() && state(&open(&saved)) == state(&five));

    let mut item = Item::new("first", Uuid::nil(), 9_000_000_000_001);
    let pin = Field::new("pin", FieldKind::Pin, secret("0000"), 9_000_000_000_001);
    item.fields.push(pin);
    let id = five.try_insert(item, 9_000_000_000_001).unwrap();
    let back = open(&five.serialize());
    assert!(state(&back) == state(&five) && back.items.len() == 1);
    let first = &back.items[&id];
    assert!(lineage::has_ids(first) && first.fields[0].rev.is_some());
    assert!(
        !first.fields[0].rev.as_ref().is_some_and(Rev::is_derived),
        "random, not derived"
    );
    assert_eq!(first.fields[0].value.expose_secret(), "0000");
}

/// Two copies below 5 at different versions still merge by the frozen format 4 rules. A
/// version 3 vault that takes in a copy the previous build upgraded to 4 becomes version 4
/// (the greater version's header wins, 03 §5), nothing gets an id, a record neither side
/// wrote is stamped `max + 1`, and the copy at 4 keeps its header the other way round.
/// (`tests/v4_binding.rs` runs the same script against an upgrade by this build, to 5.)
#[test]
fn a_version_3_copy_merging_one_upgraded_to_4_becomes_4_by_the_format_4_rules() {
    let bytes = FIXTURES.iter().find(|f| f.0 == "v3-basic").unwrap().1;
    let (at, edit) = (1_900_000_000_000, |v: &mut UnlockedVault, id| {
        v.set_field_named(id, "username", secret("ours"), 1_900_000_000_600)
    });
    let mut ours = open(bytes);
    let id = *ours.items.keys().next().unwrap();
    let mut peer = open(bytes);
    peer.set_device_id(Uuid::from_u128(0xB));
    peer.upgrade_format_to(4, &pw(), at).unwrap();
    peer.update(id, at + 500, |i| i.favorite = true).unwrap();
    edit(&mut ours, id).unwrap();
    let peer_file = peer.serialize();
    assert_eq!(
        (ours.header.format_version, &peer_file[4..6]),
        (3, &[0, 4][..])
    );

    let report = ours.merge_from(&open(&peer_file)).unwrap();
    assert!(report.header_updated && ours.header.format_version == 4);
    assert!(ours.header.slots == peer.header.slots);
    assert!(ours.items.values().all(lineage::has_no_ids));
    let merged = &ours.items[&id];
    assert!(merged.favorite && merged.modified_at == at + 601);
    let saved = ours.serialize();
    assert_eq!(&saved[4..6], &[0, 4]);
    assert!(state(&open(&saved)) == state(&ours));

    let (mut four, mut three) = (open(&peer_file), open(bytes));
    edit(&mut three, id).unwrap();
    let report = four.merge_from(&three).unwrap();
    assert!(!report.header_updated && four.header.format_version == 4);
    assert!(four.items[&id].modified_at == at + 601);
    assert!(four.items.values().all(lineage::has_no_ids));
    // And both then move to 5 as any vault at 4 does.
    four.upgrade_format(&pw(), at + 700).unwrap();
    assert!(four.header.format_version == V5 && four.items.values().all(lineage::has_ids));
}

/// The three committed files at 5 (`tests/fixtures.rs` builds them and checks what they
/// hold; here, where an id can be read, which ids they are). A value written before the
/// upgrade has the derived id of design §6, in the field form or the history form; one
/// written at 5 has a random id; a deletion of a pre-upgrade record at 5 left the
/// record's id and the field form of its value; nothing in a vault created at 5 is derived.
#[test]
fn the_committed_v5_fixtures_hold_the_ids_their_history_gives_them() {
    let [basic, history, meta] = fixtures!["v5-basic", "v5-history", "v5-meta"];
    for (name, bytes) in [basic, meta] {
        let v = open(bytes);
        assert_eq!(v.header.format_version, V5, "{name}");
        for item in v.items.values() {
            let fields = item
                .fields
                .iter()
                .flat_map(|f| f.rev.iter().chain(f.prior.iter().map(|p| &p.0)));
            let ids: Vec<&Rev> = fields
                .chain(item.history.iter().flat_map(|h| &h.rev))
                .collect();
            assert!(
                !ids.is_empty() && ids.iter().all(|r| !r.is_derived()),
                "{name}"
            );
            assert!(lineage::has_ids(item), "{name}");
        }
        assert!(write5_tests::settled(&v), "{name}");
    }

    let v = open(history.1);
    assert!(v.header.format_version == V5 && write5_tests::settled(&v));
    let at = 1_700_000_000_210;
    let login = titled(&v, "Rotated login");
    let field = |name: &str| login.fields.iter().find(|f| f.name == name).unwrap();
    let (username, password, pin) = (field("username"), field("password"), field("PIN code"));
    let entry = |value: &str| {
        let found = login
            .history
            .iter()
            .find(|h| h.value.expose_secret() == value);
        found.unwrap().rev.clone().unwrap()
    };
    // Written at 4 and still current: the field form. The rename did not move the PIN's.
    assert!(username.rev == Some(Rev::for_value(username.id, "chris@example.com")));
    assert!(pin.rev == Some(Rev::for_value(pin.id, "2222")));
    // Set at 5: random, descending from the derived id of the value it replaced, which is
    // also the id of that value's record.
    assert!(password.rev.as_ref().is_some_and(|r| !r.is_derived()));
    assert!(password.prior == [(Rev::for_value(password.id, "p3"), at + 3)]);
    assert!(entry("p3") == Rev::for_value(password.id, "p3"));
    // Records from before the upgrade: the history form, under the field or the item.
    assert!(entry("p2") == Rev::for_entry(password.id, at + 3, "p2"));
    assert!(entry("1111") == Rev::for_entry(pin.id, at + 4, "1111"));
    assert!(entry("imported long ago") == Rev::for_entry(login.id, at - 10, "imported long ago"));
    // The deletion at 5 of the record of `p1` (stamped `at + 2` at version 4).
    let mut marked: Vec<&Rev> = login.removed_history_ids.iter().map(|m| &m.rev).collect();
    let mut expected = [
        Rev::for_entry(password.id, at + 2, "p1"),
        Rev::for_value(password.id, "p1"),
    ];
    marked.sort();
    expected.sort();
    assert!(marked == expected.iter().collect::<Vec<_>>());
    // The trashed item was converted too; the item inserted at 5 got random ids.
    let trashed = titled(&v, "In the trash");
    assert!(trashed.fields[0].rev == Some(Rev::for_value(trashed.fields[0].id, "0000")));
    let made = titled(&v, "Made at 5");
    assert!(made.fields[0].rev.as_ref().is_some_and(|r| !r.is_derived()));
    assert!(
        made.history[0]
            .rev
            .as_ref()
            .is_some_and(|r| !r.is_derived())
    );
    assert!(titled(&v, "Stripped").fields.is_empty());
}

/// `upgrade_format` has nothing to do at 5, whatever the password: no KDF run, no slot
/// wrapped again, no stamp. (Every mutator is open at 5:
/// `write5_tests`, `mutators5_tests`; `merge_from5_tests`, `restore5_tests`.)
#[test]
fn upgrade_format_leaves_a_vault_at_5_as_it_is() {
    let mut five = upgraded(&rich(), 10_000);
    let before = state(&five);
    for password in [pw(), secret("wrong")] {
        assert_eq!(five.upgrade_format(&password, 1), Ok(()));
        assert!(state(&five) == before && five.header.format_version == V5);
    }
}

#[test]
fn a_file_at_5_with_a_broken_invariant_is_repaired_on_read_not_refused() {
    let mut v = upgraded(&rich(), 10_000);
    let login = v.items.values_mut().find(|i| i.title == "login").unwrap();
    let (at, field_at) = (login.modified_at, login.fields[0].modified_at);
    login.history[0].replaced_at = u64::MAX;
    login.fields[0].prior.push((Rev::random(), u64::MAX));
    let marker = HistoryTombstone {
        rev: Rev::random(),
        removed_at: u64::MAX,
    };
    login.removed_history_ids.push(marker);
    let back = open(&v.serialize());
    let login = titled(&back, "login");
    assert!(login.history.len() == 2 && login.history.iter().all(|h| h.replaced_at <= at));
    assert!(login.history[0].replaced_at == at && login.fields[0].prior[0].1 == field_at);
    assert!(login.removed_history_ids[0].removed_at == at);
}
