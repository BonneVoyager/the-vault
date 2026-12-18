//! Format 5 at the vault level, while it is under construction: the upgrade behind an
//! explicit version, a file at 5 written and read back, and the interim guard that keeps
//! every rule of format 4 off a vault at 5. In-crate, because only this crate can ask the
//! parser for a version beyond `FORMAT_VERSION` or upgrade to one.

use std::panic::{AssertUnwindSafe, catch_unwind};

use secrecy::{ExposeSecret, SecretString, SecretVec};

use super::*;
use crate::format::{VALUE_ID_VERSION as V5, encode_item_plain, encode_item_plain_for};
use crate::item::{Field, FieldKind, HistoryTombstone, Rev};
use crate::kdf::KdfParams;

macro_rules! fixtures {
    ($($name:literal),*) => {
        [$(($name, include_bytes!(concat!("../../tests/fixtures/", $name, ".vault")) as &[u8])),*]
    };
}

/// At least one file of every version below 5: with attachments, unknown keys, a legacy
/// tombstone, a rotated key.
const FIXTURES: [(&str, &[u8]); 9] = fixtures![
    "v1-basic",
    "v1-attach",
    "v1-meta",
    "v2-meta",
    "v2-trash-legacy",
    "v3-meta",
    "v4-basic",
    "v4-meta",
    "v4-epoch"
];

fn pw() -> SecretString {
    SecretString::new("correct horse battery staple".into())
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s.into())
}

/// Unlock `bytes` with a reader that goes up to format 5.
fn open(bytes: &[u8]) -> UnlockedVault {
    let file = VaultFile::parse_up_to(bytes, V5).unwrap();
    let mut vault = LockedVault { file }.unlock(&pw()).unwrap();
    vault.set_device_id(Uuid::from_u128(0xD));
    vault
}

fn upgraded(bytes: &[u8], now: Millis) -> UnlockedVault {
    let mut vault = open(bytes);
    vault.upgrade_format_to(V5, &pw(), now).unwrap();
    vault
}

type State = (Vec<u8>, Vec<(Uuid, Millis, Vec<u8>)>, usize);

/// Everything a save writes except its nonces: the header, each item's stamp and payload
/// at the vault's version, and how many plaintext unknown keys ride along.
fn state(v: &UnlockedVault) -> State {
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
fn rich() -> Vec<u8> {
    let mut v = UnlockedVault::create(&pw(), KdfParams::for_tests(), Uuid::from_u128(0xD));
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

fn titled<'a>(v: &'a UnlockedVault, title: &str) -> &'a Item {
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

        // Written, it is a format 5 file: this build's reader refuses it as newer, the
        // test reader opens it to the same vault, and its length was known beforehand.
        let saved = new.serialize();
        assert_eq!(saved.len(), new.serialized_len(), "{name}");
        let refused = LockedVault::parse(&saved).map(|_| ());
        assert_eq!(refused, Err(VaultError::UnsupportedVersion(V5)), "{name}");
        assert!(state(&open(&saved)) == state(&new), "{name}: read back");
        // The length of a save with one more item is exact at 5 too.
        let mut extra = Item::new("extra", Uuid::nil(), 1);
        extra
            .fields
            .push(Field::new("pin", FieldKind::Pin, secret("0000"), 1));
        extra.fields[0].rev = Some(Rev::random());
        let predicted = new.serialized_len_with(std::slice::from_ref(&extra), 7);
        let mut with = open(&saved);
        prepare_insert(&mut extra, None, 7, with.device_id).unwrap();
        with.items.insert(extra.id, extra);
        assert_eq!(predicted, Ok(with.serialize().len()), "{name}");

        // 5 is in every AAD: the same bytes labelled 4 open nothing, by password or by
        // key, and the source file labelled 5 opens nothing either.
        let relabel = |bytes: &[u8], version: u16| {
            let mut bytes = bytes.to_vec();
            bytes[4..6].copy_from_slice(&version.to_be_bytes());
            VaultFile::parse_up_to(&bytes, V5).map(|file| LockedVault { file })
        };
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
    let mut session = UnlockedVault::create(&pw(), KdfParams::for_tests(), Uuid::from_u128(0xD));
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
    session.upgrade_format_to(V5, &pw(), 6_000).unwrap();
    assert!(state(&session).1 == state(&file).1);
    let item = titled(&session, "carried");
    assert!(item.fields[0].rev.as_ref().is_some_and(Rev::is_derived));
    assert!(item.fields[0].prior.is_empty() && item.removed_history_ids.is_empty());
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

type Call<'a> = Box<dyn Fn(&mut UnlockedVault) -> Result<(), VaultError> + 'a>;

macro_rules! call {
    ($v:ident => $call:expr) => {
        (
            stringify!($call),
            Box::new(|$v: &mut UnlockedVault| $call.map(|_| ())) as Call,
        )
    };
}

#[test]
fn a_vault_at_5_refuses_every_rule_of_format_4_and_stays_as_it_is() {
    let bytes = rich();
    let (mut five, mut four) = (upgraded(&bytes, 10_000), open(&bytes));
    let (id, bin) = (titled(&five, "login").id, titled(&five, "trashed").id);
    let (field, at) = (
        titled(&five, "login").fields[0].id,
        titled(&five, "login").history[0].replaced_at,
    );
    let kek = SecretVec::new(vec![7u8; 32]);
    let kdf = KdfParams::for_tests;
    let peer = open(&bytes);
    #[rustfmt::skip]
    let calls = [
        call!(v => v.try_insert(Item::new("new", Uuid::nil(), 1), 1)),
        call!(v => v.update(id, 1, |i| i.title.push('x'))),
        call!(v => v.set_field(id, field, secret("p4"), 1)),
        call!(v => v.set_field_named(id, "no such name", secret("p4"), 1)),
        call!(v => v.remove_field(id, field, 1)),
        call!(v => v.remove_history_entry(id, at, 1)),
        call!(v => v.clear_history(id, 1)),
        call!(v => v.delete(id, 1)),
        call!(v => v.recover(bin, 1)),
        call!(v => v.delete_permanently(bin, 1)),
        call!(v => v.add_attachment_ref(id, crate::attachment::new_ref("a", 1, 1).unwrap(), 1)),
        call!(v => v.remove_attachment_ref(id, Uuid::nil(), 1)),
        call!(v => v.replace_attachment_refs(&[], 1)),
        call!(v => v.change_password(&pw(), &pw(), kdf(), 1)),
        call!(v => v.try_add_enclave_slot(&kek, 1)),
        call!(v => v.try_add_enclave_slot_with_created_at(&kek, 1, 1)),
        call!(v => v.remove_slot(Uuid::nil(), 1)),
        call!(v => v.rotate_vault_key(&pw(), 1)),
        call!(v => v.change_password_and_rotate(&pw(), &pw(), kdf(), 1)),
        call!(v => v.replace_attachment_refs_and_rotate(&[], &pw(), None, None, 1)),
        call!(v => v.merge_from(&peer)),
        call!(v => v.restore_content_from(&peer, RestoreSource::SameKey, 1)),
    ];
    let before = state(&five);
    for (name, call) in &calls {
        assert_eq!(
            call(&mut five),
            Err(VaultError::UnsupportedVersion(V5)),
            "{name}"
        );
        assert!(state(&five) == before, "{name} changed the vault");
    }
    // The ones that cannot report an error: two do nothing, two panic as on any refusal.
    assert_eq!(
        (
            five.expire_deleted(u64::MAX, 1),
            five.purge_tombstones_older_than(u64::MAX)
        ),
        (0, 0)
    );
    let insert = catch_unwind(AssertUnwindSafe(|| {
        five.insert(Item::new("new", Uuid::nil(), 1), 1)
    }));
    let enroll = catch_unwind(AssertUnwindSafe(|| five.add_enclave_slot(&kek, 1)));
    assert!(insert.is_err() && enroll.is_err() && state(&five) == before);
    // `upgrade_format` has nothing to do at 5, whatever the password: it must never wrap
    // such a vault for the older version this build still writes.
    for password in [pw(), secret("wrong")] {
        assert_eq!(five.upgrade_format(&password, 1), Ok(()));
        assert!(state(&five) == before && five.header.format_version == V5);
    }
    // A format 4 vault does not take a format 5 one in by its own rules either.
    let before = state(&four);
    let newer = Err(VaultError::UnsupportedVersion(V5));
    assert_eq!(four.merge_from(&five).map(|_| ()), newer);
    assert_eq!(
        four.restore_content_from(&five, RestoreSource::SameKey, 1)
            .map(|_| ()),
        newer
    );
    assert!(state(&four) == before);
    // The guards have teeth: the same calls do change a vault that is not at 5.
    assert!(four.expire_deleted(u64::MAX, 6_000) == 1 && four.delete(id, 7_000).is_ok());
    assert!(state(&four) != before);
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
