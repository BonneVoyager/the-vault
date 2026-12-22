//! `merge_from` as soon as either vault is at format 5 (`docs/format-5-design.md` §4
//! "Restamp", §5 the upgrade laws, §6 "rules by version"). In-crate, because the tests
//! read ids and lineages, which the public API never shows. An id is compared, never printed.

use secrecy::{ExposeSecret, SecretString, SecretVec};

use super::fleet5::copy;
use super::format5_tests::{FIXTURES, open, pw, rich, secret, state, titled, upgraded};
use super::merge::item_eq;
use super::write5_tests::five;
use super::*;
use crate::format::VALUE_ID_VERSION as V5;
use crate::item::{Extras, Field, FieldKind};
use crate::kdf::KdfParams;

/// One unknown key, for a header, a KDF map or a record.
fn key(value: &str) -> Extras {
    let text = |s: &str| ciborium::Value::Text(s.into());
    vec![(text("k"), text(value))]
}

/// The vault in `bytes` as one device holds it.
fn device(bytes: &[u8], n: u128) -> UnlockedVault {
    let mut v = open(bytes);
    v.set_device_id(Uuid::from_u128(n));
    v
}

fn up(mut v: UnlockedVault, now: Millis) -> UnlockedVault {
    v.upgrade_format(&pw(), now).unwrap();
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

/// Owner decision 2026-12-18 (security review W1). The version ranks before `key_epoch`
/// in the header tuple, so the upgrade of a device still on the old key would outrank a
/// rotation made at format 4 and put the rotated device back on the replaced key. Such a
/// pair is refused in both directions, before anything is touched; the rotated device
/// upgrades itself and then wins by its epoch, whatever the stamps.
#[test]
fn the_upgrade_of_a_device_on_the_old_key_cannot_undo_a_rotation() {
    let bytes = rich();
    let (mut a, mut b) = (device(&bytes, 0xA), device(&bytes, 0xB));
    let id = titled(&a, "login").id;
    a.rotate_vault_key(&pw(), 20_000).unwrap();
    b.upgrade_format(&pw(), 30_000).unwrap();
    b.update(id, 31_000, |i| i.title = "theirs".into()).unwrap();
    let (rotated, old) = (a.local_state_tag(), b.local_state_tag());
    assert!(refused(&mut a, &b) && a.key_epoch() == 1 && a.header.format_version == 4);
    // Typed (2026-12-19), with a fixed text that holds nothing of either file; reworded
    // 2026-12-21 so that it is true of both refusals.
    let text = "merge refused: the vault at the newer format version does not hold the key \
                the other vault rotated to; upgrade the vault at the older format version first";
    assert_eq!(VaultError::StaleKeyEpoch.to_string(), text);
    assert!(refused(&mut b, &a) && b.key_epoch() == 0 && rotated != old);
    // A upgrades itself, at an EARLIER stamp than B did: its epoch decides, not the stamp.
    // Its header, with the unknown keys it carries, and its key are B's afterwards.
    a.upgrade_format(&pw(), 25_000).unwrap();
    (a.header.extras, a.header.kdf_extras) = (key("header"), key("kdf"));
    let report = a.merge_from(&b).unwrap();
    assert!(!report.header_updated && report.updated == 1 && a.local_state_tag() == rotated);
    let report = b.merge_from(&a).unwrap();
    assert!(report.header_updated && b.key_epoch() == 1 && b.local_state_tag() == rotated);
    assert!(b.header.extras == key("header") && b.header.kdf_extras == key("kdf"));
    assert!(state(&b) == state(&a) && state(&open(&b.serialize())) == state(&b));
}

/// Whether `ours` refuses `peer` with the stale-key error and is left exactly as it was:
/// the header bytes, every record and the key.
fn refused(ours: &mut UnlockedVault, peer: &UnlockedVault) -> bool {
    let before = (state(ours), ours.local_state_tag());
    ours.merge_from(peer).err() == Some(VaultError::StaleKeyEpoch)
        && (state(ours), ours.local_state_tag()) == before
}

/// Whether the file `v` saves opens with `password`.
fn opens(v: &UnlockedVault, password: &SecretString) -> bool {
    let file = VaultFile::parse(&v.serialize()).unwrap();
    LockedVault { file }.unlock(password).is_ok()
}

fn change_and_rotate(v: &mut UnlockedVault, now: Millis) {
    let (new, kdf) = (secret("new"), KdfParams::for_tests());
    v.change_password_and_rotate(&pw(), &new, kdf, now).unwrap();
}

/// Owner decision 2026-12-21 (security review W2). At equal epochs and two versions the
/// version alone decided, so a rotation made at 5 took the header of a device that had
/// changed its password, with a rotation, at 4 and LATER: the new password no longer
/// opened the file and the old one did. Two keys at one epoch and two versions are
/// refused in both directions before anything is touched; the device at 4 upgrades itself,
/// and the pair then merges as two vaults at one version do, by the later header stamp.
#[test]
fn a_rotation_at_5_cannot_undo_a_later_password_change_made_at_4() {
    let bytes = rich();
    let (mut a, mut b) = (device(&bytes, 0xA), device(&bytes, 0xB));
    b.upgrade_format(&pw(), 10_000).unwrap();
    b.rotate_vault_key(&pw(), 20_000).unwrap();
    change_and_rotate(&mut a, 50_000);
    assert!((a.header.format_version, a.key_epoch()) == (4, 1));
    assert!((b.header.format_version, b.key_epoch()) == (V5, 1));
    let (changed, earlier) = (a.local_state_tag(), b.local_state_tag());
    assert!(refused(&mut a, &b) && refused(&mut b, &a) && changed != earlier);
    let new = secret("new");
    assert!(opens(&a, &new) && !opens(&a, &pw()) && opens(&b, &pw()));
    // The way out: A upgrades itself, with its own password. Its header stamp moves past
    // its last one even on a clock that is behind, and neither its key nor its epoch does.
    a.upgrade_format(&new, 10).unwrap();
    assert!(a.header.format_version == V5 && a.header.slots_modified_at == Some(50_001));
    assert!(a.key_epoch() == 1 && a.local_state_tag() == changed);
    // Now the later change wins, whoever merges first, and both hold one header and key.
    let (mut a2, mut b2) = (copy(&a), copy(&b));
    assert!(!a.merge_from(&b).unwrap().changed());
    assert!(b.merge_from(&a).unwrap().header_updated);
    assert!(b2.merge_from(&a2).unwrap().header_updated && !a2.merge_from(&b2).unwrap().changed());
    for v in [&a, &b, &a2, &b2] {
        assert!(state(v) == state(&a) && v.local_state_tag() == changed);
    }
    assert!(opens(&b, &new) && !opens(&b, &pw()) && state(&open_with(&b, &new)) == state(&a));
}

/// A clock as the app passes one: far past every stamp these tests write.
const WALL: Millis = 1_800_000_000_000;

fn fixture(name: &str) -> &'static [u8] {
    FIXTURES.iter().find(|f| f.0 == name).unwrap().1
}

/// Owner decision 2026-12-21 (review W-a of package 5): an upgrade changes no key and no
/// password, so it stamps the header one past its own stamp, whatever clock the caller
/// passes; a header that never had a stamp reads as 0 and gets 1, and the file such a
/// vault saved first (stamped 1 by that save) gets 2.
#[test]
fn an_upgrade_stamps_one_past_the_header_stamp_whatever_the_clock() {
    let (rich, unstamped) = (rich(), fixture("v1-empty"));
    let saved = open(unstamped).serialize();
    assert!(open(unstamped).header.slots_modified_at.is_none());
    for (bytes, name) in [
        (&rich[..], "4"),
        (unstamped, "unstamped"),
        (&saved, "saved"),
    ] {
        let before = open(bytes).header.slots_stamp();
        assert!((before == 0) == (name == "unstamped") && before < WALL);
        for now in [0, before, WALL, u64::MAX] {
            let v = up(device(bytes, 0xA), now);
            assert!(v.header.format_version == V5, "{name}");
            assert!(v.header.slots_modified_at == Some(before + 1), "{name}");
            assert!(v.header.slots_device_id == Some(Uuid::from_u128(0xA)));
        }
    }
}

/// The ordinary upgrade of a vault on several devices: each upgrades the file it holds,
/// at its own clock. Both land on one stamp with slot sets that differ in their nonces,
/// and the header tuple still orders them: the greater device id wins on both sides, and
/// for one device id used twice the slot bytes do. One merge each way and both hold one
/// header and one state, in silence afterwards. From a stamped and a never-stamped file.
#[test]
fn two_upgrades_of_one_file_at_different_clocks_end_on_one_header() {
    let rich = rich();
    for bytes in [&rich[..], fixture("v1-empty")] {
        for (one, two) in [(0xA, 0xB), (0xB, 0xA), (0xA, 0xA)] {
            let (a, b) = (up(device(bytes, one), WALL), up(device(bytes, two), 7));
            assert!(a.header.slots_modified_at == b.header.slots_modified_at);
            assert!(state(&a).0 != state(&b).0 && state(&a).1 == state(&b).1);
            let (mut ab, mut ba) = (copy(&a), copy(&b));
            let adopted = [&mut ab, &mut ba].map(|v| {
                let peer = if v.header.slots == a.header.slots {
                    &b
                } else {
                    &a
                };
                v.merge_from(peer).unwrap().header_updated
            });
            assert!(adopted[0] != adopted[1] && state(&ab) == state(&ba));
            let winner = if adopted[0] { &b } else { &a };
            assert!(state(&ab) == state(winner) && opens(&ab, &pw()));
            assert!(one == two || winner.device_id == Uuid::from_u128(one.max(two)));
            for peer in [&a, &b, &ba] {
                assert!(!ab.merge_from(peer).unwrap().changed());
            }
        }
    }
}

/// The defect of W-a, in both orders. Two devices replace the key separately, one at 4
/// and one at 5: refused until the device at 4 upgrades, as the app does it, with the wall
/// clock. That upgrade must not make its side the later one: whichever change was made
/// LATER wins, whoever merges first, and its password is the one that opens every copy.
/// (With the clock as the stamp, the device that upgraded last won both.)
#[test]
fn an_upgrade_at_the_wall_clock_leaves_the_later_of_two_rotations_the_winner() {
    let (bytes, new) = (rich(), secret("new"));
    for later_at_5 in [true, false] {
        // The side that must lose carries the greater device id.
        let ids = if later_at_5 { (0xB, 0xA) } else { (0xA, 0xB) };
        let (mut a, mut b) = (device(&bytes, ids.0), device(&bytes, ids.1));
        b.upgrade_format(&pw(), 10_000).unwrap();
        let (earlier, later) = match later_at_5 {
            true => (&mut a, &mut b),
            false => (&mut b, &mut a),
        };
        earlier.rotate_vault_key(&pw(), 20_000).unwrap();
        change_and_rotate(later, 50_000);
        let key = later.local_state_tag();
        assert!((a.header.format_version, b.header.format_version) == (4, V5));
        assert!(refused(&mut a, &b) && refused(&mut b, &a), "{later_at_5}");
        let (own, last) = if later_at_5 {
            (pw(), 20_000)
        } else {
            (secret("new"), 50_000)
        };
        a.upgrade_format(&own, WALL).unwrap();
        assert!(a.header.slots_modified_at == Some(last + 1), "{later_at_5}");
        let (mut a2, mut b2) = (copy(&a), copy(&b));
        assert!(a.merge_from(&b).unwrap().header_updated == later_at_5);
        assert!(b.merge_from(&a).unwrap().header_updated != later_at_5);
        assert!(b2.merge_from(&a2).unwrap().header_updated != later_at_5);
        assert!(a2.merge_from(&b2).unwrap().header_updated == later_at_5);
        for v in [&a, &b, &a2, &b2] {
            assert!(
                state(v) == state(&a) && v.local_state_tag() == key,
                "{later_at_5}"
            );
            assert!(opens(v, &new) && !opens(v, &pw()), "{later_at_5}");
        }
    }
}

/// A header that never carried a stamp holds no slot change to protect, so its upgrade
/// gets the least stamp there is and cannot outrank a real change: a twin that upgraded
/// and then changed its password keeps its header against a later upgrade of the old
/// file made at the wall clock, in both directions.
#[test]
fn the_upgrade_of_a_never_stamped_file_loses_to_a_real_change_made_before_it() {
    let bytes = fixture("v1-empty");
    let (new, kdf) = (secret("new"), KdfParams::for_tests());
    let mut changed = up(device(bytes, 0xA), 10_000);
    changed.change_password(&pw(), &new, kdf, 20_000).unwrap();
    let late = up(device(bytes, 0xB), WALL);
    assert!(late.header.slots_modified_at == Some(1));
    assert!(changed.header.slots_modified_at == Some(20_000));
    let (mut ours, mut theirs) = (copy(&late), copy(&changed));
    assert!(ours.merge_from(&changed).unwrap().header_updated);
    assert!(!theirs.merge_from(&late).unwrap().changed());
    assert!(state(&ours) == state(&changed) && state(&theirs) == state(&changed));
    assert!(opens(&ours, &new) && !opens(&ours, &pw()));
}

fn open_with(v: &UnlockedVault, password: &SecretString) -> UnlockedVault {
    let file = VaultFile::parse(&v.serialize()).unwrap();
    let mut back = LockedVault { file }.unlock(password).unwrap();
    back.set_device_id(v.device_id);
    back
}

/// The refusal of 2026-12-21 is for two versions only: two vaults at ONE version that
/// each rotated once still merge, and the later header stamp decides, at 4 (the frozen
/// merge) and at 5.
#[test]
fn at_one_version_two_keys_at_equal_epochs_still_fall_to_the_later_stamp() {
    let bytes = rich();
    for at_5 in [false, true] {
        let (mut a, mut b) = (device(&bytes, 0xA), device(&bytes, 0xB));
        if at_5 {
            a.upgrade_format(&pw(), 10_000).unwrap();
            b.upgrade_format(&pw(), 10_000).unwrap();
        }
        b.rotate_vault_key(&pw(), 20_000).unwrap();
        change_and_rotate(&mut a, 50_000);
        let changed = a.local_state_tag();
        assert!(a.header.format_version == b.header.format_version, "{at_5}");
        assert!((a.key_epoch(), b.key_epoch()) == (1, 1) && b.local_state_tag() != changed);
        assert!(!a.merge_from(&b).unwrap().changed(), "{at_5}");
        assert!(b.merge_from(&a).unwrap().header_updated, "{at_5}");
        assert!(
            state(&b) == state(&a) && b.local_state_tag() == changed,
            "{at_5}"
        );
    }
}

/// What the refusal of 2026-12-21 must leave alone: two vaults on ONE key at versions 4
/// and 5 and equal epochs merge as before, whatever became of their slot sets. The vault
/// at 5 keeps its header; the one at 4 takes it whole, as its own upgrade, whatever the
/// stamps (so a password changed at 4 without a rotation is still dropped for the header
/// of the upgraded twin, as before).
#[test]
fn two_versions_on_one_key_merge_whatever_became_of_their_slot_sets() {
    type Change = fn(&mut UnlockedVault);
    let keep: Change = |_| {};
    let password: Change = |v| {
        let (new, kdf) = (secret("new"), KdfParams::for_tests());
        v.change_password(&pw(), &new, kdf, 40_000).unwrap();
    };
    let enclave: Change = |v| {
        v.add_enclave_slot(&SecretVec::new(vec![9u8; 32]), 40_000);
    };
    let cases: [(&str, bool, Change, Change); 6] = [
        ("never rotated", false, keep, keep),
        ("password changed at 4", false, password, keep),
        ("password changed at 5", false, keep, password),
        ("enclave slot added at 4", false, enclave, keep),
        ("enclave slot added at 5", false, keep, enclave),
        ("one rotation both have seen", true, keep, keep),
    ];
    for (name, rotated, at_4, at_5) in cases {
        let mut base = open(&rich());
        if rotated {
            base.rotate_vault_key(&pw(), 6_000).unwrap();
        }
        let bytes = base.serialize();
        let (mut low, mut high) = (device(&bytes, 0xA), device(&bytes, 0xB));
        high.upgrade_format(&pw(), 30_000).unwrap();
        at_4(&mut low);
        at_5(&mut high);
        let key = low.local_state_tag();
        assert!(low.header.format_version == 4 && low.key_epoch() == u64::from(rotated));
        assert!(high.key_epoch() == low.key_epoch() && high.local_state_tag() == key);
        let was = state(&high);
        assert!(
            !high.merge_from(&low).unwrap().changed() && state(&high) == was,
            "{name}"
        );
        assert!(low.merge_from(&high).unwrap().header_updated, "{name}");
        assert!(state(&low) == was && low.local_state_tag() == key, "{name}");
    }
}

/// The plumbing `merge_from` at 5 shares with the frozen path (03 §5 "Record-level unknown
/// keys", the report), one case per rule (security review 2026-12-18 W3).
#[test]
fn record_keys_and_the_report_follow_the_rules_of_the_frozen_path() {
    const T: Millis = 9_100_000_000_000;
    // Ours at 5 against a file from before version 3, whose plaintext keys nothing binds
    // (no reader below 3 keeps one; these are planted): they are never taken, not with an
    // item only the peer holds, not with its later record of an item, and they are no
    // difference between two records.
    let bytes = FIXTURES.iter().find(|f| f.0 == "v2-meta").unwrap().1;
    let (mut ours, mut peer) = (upgraded(bytes, T), device(bytes, 0xB));
    let x = *ours.items.iter().find(|i| !i.1.is_deleted()).unwrap().0;
    let z = ours.insert(Item::new("ours alone", Uuid::nil(), T), T);
    ours.record_extras.insert(x, key("ours"));
    peer.update(x, T, |i| i.title = "theirs".into()).unwrap();
    let y = peer.insert(Item::new("theirs alone", Uuid::nil(), T), T);
    peer.record_extras
        .extend([(x, key("unbound")), (y, key("unbound"))]);
    let (held, report) = (ours.items.len(), ours.merge_from(&peer).unwrap());
    // The item only we hold counts as unchanged; theirs' later record is taken as it is.
    assert!((report.added, report.updated, report.deleted) == (1, 1, 0));
    assert!(report.unchanged == held - 1 && ours.items[&x].modified_at == T);
    assert!(ours.record_extras.len() == 1 && ours.record_extras[&x] == key("ours"));
    // Between two vaults at 5 the keys go with the item winner: a tie of two equal items
    // falls to the greater key bytes on both sides (two records at one stamp: one past
    // it); a strip takes the keys away on the peer too and counts as deleted; an item
    // only the peer holds brings its keys.
    let (mut a, mut b) = (copy(&ours), copy(&ours));
    a.record_extras.insert(z, key("a"));
    b.record_extras.insert(z, key("b"));
    b.delete(x, T + 1).unwrap();
    b.delete_permanently(x, T + 2).unwrap();
    let n = b.insert(Item::new("new", Uuid::nil(), T), T);
    b.record_extras.insert(n, key("new"));
    let (a_was, b_was) = (copy(&a), copy(&b));
    let (to_a, to_b) = (a.merge_from(&b_was).unwrap(), b.merge_from(&a_was).unwrap());
    assert!((to_a.added, to_a.updated, to_a.deleted) == (1, 1, 1));
    assert!((to_b.added, to_b.updated, to_b.deleted) == (0, 1, 0));
    assert!(state(&a) == state(&b) && a.record_extras == b.record_extras);
    assert!(a.record_extras[&z] == key("b") && a.items[&z].modified_at == T + 1);
    assert!(a.record_extras[&n] == key("new") && !a.record_extras.contains_key(&x));
}

/// Security review 2026-12-18 W4: past `u64::MAX` (a hand-made stamp) there is no later
/// stamp for two records that differ. The side whose record wins the tie holds what it
/// held and reports nothing, however often the other record comes in; the other side
/// takes the winner once.
#[test]
fn at_the_last_stamp_the_side_whose_record_wins_a_tie_reports_no_change() {
    let (mut a, id, ..) = five();
    let mut b = copy(&a);
    for (v, title) in [(&mut a, "a"), (&mut b, "b")] {
        let item = v.items.get_mut(&id).unwrap();
        (item.title, item.modified_at) = (title.into(), u64::MAX);
    }
    let (a_was, b_was) = (copy(&a), copy(&b));
    let changed = |v: &mut UnlockedVault, peer| v.merge_from(peer).unwrap().changed();
    assert!(changed(&mut a, &b_was) && !changed(&mut b, &a_was) && state(&a) == state(&b));
    assert!(!changed(&mut a, &b_was) && !changed(&mut b, &a_was) && a.items[&id].title == "b");
}
