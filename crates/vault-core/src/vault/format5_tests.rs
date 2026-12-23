//! Format 5 at the vault level: the upgrade of every older version and a file at 5 written
//! and read back (the mutators at 5: `write5_tests`, `mutators5_tests`). In-crate, because
//! the tests read ids and the normal form, which the public API does not show.

use secrecy::{ExposeSecret, SecretString};

use super::*;
use crate::format::{VALUE_ID_VERSION as V5, encode_item_plain_for};
use crate::item::Rev;

macro_rules! fixtures {
    ($($name:literal),*) => {
        [$(($name, include_bytes!(concat!("../../tests/fixtures/", $name, ".vault")) as &[u8])),*]
    };
}

pub(super) fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".into())
}

pub(super) fn secret(s: &str) -> SecretString {
    SecretString::new(s.into())
}

/// Unlock `bytes` by password, as device `0xD`.
pub(super) fn open(bytes: &[u8]) -> UnlockedVault {
    let file = VaultFile::parse(bytes).unwrap();
    let mut vault = LockedVault { file }.unlock(&pw()).unwrap();
    vault.set_device_id(Uuid::from_u128(0xD));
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

pub(super) fn titled<'a>(v: &'a UnlockedVault, title: &str) -> &'a Item {
    v.items.values().find(|i| i.title == title).unwrap()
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
