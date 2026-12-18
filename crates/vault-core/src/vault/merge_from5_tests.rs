//! `merge_from` as soon as either vault is at format 5 (`docs/format-5-design.md` §4
//! "Restamp", §5 the upgrade laws, §6 "rules by version"). In-crate, because a vault at 5
//! exists only here. An id is compared, never printed.

use secrecy::ExposeSecret;

use super::format5_tests::{FIXTURES, open, pw, rich, secret, state, titled, upgraded};
use super::merge::item_eq;
use super::*;
use crate::format::VALUE_ID_VERSION as V5;
use crate::item::{Field, FieldKind};

/// The vault in `bytes` as one device holds it.
fn device(bytes: &[u8], n: u128) -> UnlockedVault {
    let mut v = open(bytes);
    v.set_device_id(Uuid::from_u128(n));
    v
}

fn up(mut v: UnlockedVault, now: Millis) -> UnlockedVault {
    v.upgrade_format_to(V5, &pw(), now).unwrap();
    v
}

/// Two files of the built vault after its devices parted at format 4: both wrote the
/// password, one deleted a history record, one renamed the item, each added an item.
fn parted() -> (Vec<u8>, Vec<u8>) {
    let bytes = rich();
    let (mut one, mut two) = (device(&bytes, 0xA), device(&bytes, 0xB));
    let id = titled(&one, "login").id;
    one.set_field_named(id, "password", secret("left"), 20_000)
        .unwrap();
    one.remove_history_entry(id, 2_001, 21_000).unwrap();
    one.insert(Item::new("only one", Uuid::nil(), 22_000), 22_000);
    two.set_field_named(id, "password", secret("right"), 20_500)
        .unwrap();
    two.update(id, 23_000, |i| i.title = "renamed".into())
        .unwrap();
    let mut other = Item::new("only two", Uuid::nil(), 22_000);
    let pin = Field::new("pin", FieldKind::Pin, secret("1"), 22_000);
    other.fields.push(pin);
    two.insert(other, 22_000);
    (one.serialize(), two.serialize())
}

#[test]
fn every_older_vault_takes_a_format_5_peer_in_as_its_own_upgrade() {
    let rich = rich();
    for (name, bytes) in FIXTURES.into_iter().chain([("rich", &rich[..])]) {
        let (mut peer, mut ours) = (upgraded(bytes, 9_000_000_000_000), open(bytes));
        // Adoption by merge is the upgrade: the peer's header, our own items converted,
        // nothing restamped, and a file the password opens.
        let report = ours.merge_from(&peer).unwrap();
        assert!(
            report.header_updated && report.unchanged == ours.items.len(),
            "{name}"
        );
        assert!(
            report.added + report.updated + report.deleted == 0,
            "{name}"
        );
        assert!(
            state(&ours) == state(&peer),
            "{name}: not the upgraded vault"
        );
        assert!(
            state(&open(&ours.serialize())) == state(&peer),
            "{name}: read back"
        );
        // The other way round: the format 5 vault keeps its header and finds every item
        // of the older file, read as format 5 holds it, to be the one it has.
        let report = peer.merge_from(&open(bytes)).unwrap();
        assert!(!report.changed() && state(&peer) == state(&ours), "{name}");
    }
}

#[test]
fn states_upgraded_then_merged_equal_one_upgraded_and_the_other_read_as_it_is() {
    let (one, two) = parted();
    let peer = up(device(&two, 0xB), 31_000);
    let merged = |mut ours: UnlockedVault, theirs: &UnlockedVault| {
        let report = ours.merge_from(theirs).unwrap();
        assert!(report.added == 1 && report.updated == 1 && report.changed());
        ours
    };
    // up(S1) with up(S2); up(S1) with S2 as a format 4 file; S1 itself with up(S2).
    let both_up = merged(up(device(&one, 0xA), 30_000), &peer);
    let one_up = merged(up(device(&one, 0xA), 30_000), &device(&two, 0xB));
    let adopted = merged(device(&one, 0xA), &peer);
    assert!(state(&both_up).1 == state(&one_up).1 && state(&both_up) == state(&adopted));
    // The later of two format 5 headers wins; against a format 4 peer ours stays.
    assert!(state(&both_up).0 == state(&peer).0 && state(&one_up).0 != state(&peer).0);
    assert!(one_up.header.format_version == V5 && adopted.header.format_version == V5);
    // What the items became: the later password with the rename; the earlier one, a copy
    // from before format 5, recorded at its own stamp; the record deleted at format 4
    // gone from both sides' entries; the peer's own item with its ids, in a file that
    // reads back (the writer asserts every id).
    let login = titled(&one_up, "renamed");
    let held = |value: &str| {
        let holds = |h: &&HistoryEntry| h.value.expose_secret() == value;
        let entries = login.history.iter().filter(holds);
        entries.map(|h| h.replaced_at).collect::<Vec<_>>()
    };
    assert!(login.fields[0].value.expose_secret() == "right" && login.modified_at == 23_001);
    assert!(held("left") == [20_000] && held("p1").is_empty());
    // Each device recorded the value it replaced under its own stamp: two entries, as
    // format 4 kept them (an id from before format 5 is derived from the stamp too).
    assert!(held("p3") == [20_500, 20_000]);
    assert!(one_up.items.values().all(lineage::has_ids) && one_up.items.len() == 5);
    assert!(state(&open(&one_up.serialize())) == state(&one_up));
}

#[test]
fn two_format_5_devices_write_the_same_records_whoever_merges_first() {
    let mut base = upgraded(&rich(), 10_000);
    let login = titled(&base, "login").id;
    let tie = base.insert(Item::new("tie", Uuid::nil(), 11_000), 11_000);
    let later = base.insert(Item::new("later", Uuid::nil(), 11_000), 11_000);
    let old = base.insert(Item::new("old", Uuid::nil(), 11_000), 11_000);
    let bytes = base.serialize();
    let (mut a, mut b) = (device(&bytes, 0xA), device(&bytes, 0xB));
    // A record neither side holds; two records at one stamp; one side's later record.
    a.set_field_named(login, "password", secret("left"), 20_000)
        .unwrap();
    b.update(login, 21_000, |i| i.title = "renamed".into())
        .unwrap();
    a.update(tie, 20_000, |i| i.title = "tie a".into()).unwrap();
    b.update(tie, 20_000, |i| i.title = "tie b".into()).unwrap();
    b.update(later, 20_000, |i| i.favorite = true).unwrap();
    // B's later record comes with a record-level unknown key, and one item is as a build
    // from before attribute stamps left it: no title stamp, and the copies differ.
    let key = vec![(
        ciborium::Value::Text("k".into()),
        ciborium::Value::Bool(true),
    )];
    b.record_extras.insert(later, key.clone());
    for v in [&mut a, &mut b] {
        v.items.get_mut(&old).unwrap().title_modified_at = None;
    }
    b.items.get_mut(&old).unwrap().favorite = true;
    let (a0, b0) = (device(&a.serialize(), 0xA), device(&b.serialize(), 0xB));
    let (to_a, to_b) = (a.merge_from(&b0).unwrap(), b.merge_from(&a0).unwrap());
    // Both directions write the same items, byte for byte, under the same stamps.
    assert!(state(&a) == state(&b) && !to_a.header_updated);
    assert!((to_a.updated, to_a.unchanged) == (4, 2) && (to_b.updated, to_b.unchanged) == (3, 3));
    // Neither input's record: one past both. Two records at one stamp: one past it on
    // BOTH sides, though the result's content is one side's. Theirs' record at a later
    // stamp: adopted as it is, its device id with it.
    let stamp = |v: &UnlockedVault, id| (v.items[&id].modified_at, v.items[&id].device_id);
    assert!(stamp(&a, login).0 == 21_001 && stamp(&a, tie).0 == 20_001);
    assert!(a.items[&tie].title == "tie b" && stamp(&a, later) == (20_000, b0.device_id()));
    // The record-level key came with the winning record; the unstamped title was pinned
    // where it stood before the record's stamp moved.
    assert!(a.record_extras.get(&later) == Some(&key) && b.record_extras.len() == 1);
    assert!(stamp(&a, old).0 == 11_001 && a.items[&old].title_modified_at == Some(11_000));
    // Nothing is left to do, in either direction, and the file reads back.
    assert!(!a.merge_from(&b0).unwrap().changed() && !a.merge_from(&b).unwrap().changed());
    assert!(!b.merge_from(&a0).unwrap().changed() && state(&open(&a.serialize())) == state(&a));
    // One direction after the other ends in the same bytes as both at once.
    let (mut first, mut second) = (device(&a0.serialize(), 0xA), device(&b0.serialize(), 0xB));
    first.merge_from(&second).unwrap();
    assert!(second.merge_from(&first).unwrap().changed());
    assert!(state(&first) == state(&second) && state(&first) == state(&a));
    assert!(!first.merge_from(&second).unwrap().changed());
}

#[test]
fn an_older_vault_refuses_a_format_5_peer_whose_header_has_no_stamp() {
    let bytes = rich();
    let (mut ours, mut peer) = (open(&bytes), upgraded(&bytes, 10_000));
    let id = titled(&peer, "login").id;
    peer.update(id, 20_000, |i| i.title = "theirs".into())
        .unwrap();
    // No writer makes this header; it is never adopted (L-02), and without it our slots
    // would open nothing at the new version. Refused before anything is touched.
    peer.header.slots_modified_at = None;
    let before = state(&ours);
    let refused = ours.merge_from(&peer);
    assert!(matches!(refused, Err(VaultError::Malformed(_))) && state(&ours) == before);
    // A vault already at 5 keeps its header and takes the items.
    let mut five = upgraded(&bytes, 30_000);
    let header = state(&five).0;
    let report = five.merge_from(&peer).unwrap();
    assert!(!report.header_updated && report.updated == 1 && state(&five).0 == header);
    assert!(five.items[&id].title == "theirs" && five.items[&id].modified_at == 20_000);
    // Another vault is refused as ever.
    let other = upgraded(&rich(), 10_000);
    let before = state(&five);
    let refused = five.merge_from(&other);
    assert!(matches!(refused, Err(VaultError::Malformed(_))) && state(&five) == before);
}

#[test]
fn merged_item_is_what_merge_from_leaves_whatever_the_two_versions() {
    let (one, two) = parted();
    for (ours_up, peer_up) in [(false, false), (true, false), (false, true), (true, true)] {
        let at = |bytes: &[u8], n, upgrade| match upgrade {
            true => up(device(bytes, n), 30_000 + n as u64),
            false => device(bytes, n),
        };
        let (mut a, b) = (at(&one, 0xA, ours_up), at(&two, 0xB, peer_up));
        let ids: Vec<Uuid> = a.items.keys().chain(b.items.keys()).copied().collect();
        let predicted = ids.iter().map(|id| a.merged_item(&b, *id).unwrap());
        let predicted: Vec<Item> = predicted.collect();
        assert!(a.merged_item(&b, Uuid::nil()).is_none() && ids.len() == 8);
        a.merge_from(&b).unwrap();
        for mut item in predicted {
            // The content to the member; the stamp is the saved one or one before it.
            let saved = &a.items[&item.id];
            assert!(
                saved.modified_at - item.modified_at <= 1,
                "{ours_up} {peer_up}"
            );
            item.modified_at = saved.modified_at;
            let same = item_eq(&item, saved) && item.created_at == saved.created_at;
            assert!(same, "{ours_up} {peer_up}");
        }
    }
}
