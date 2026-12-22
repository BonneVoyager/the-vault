//! Format version 4 (01 §4 "Version 4", security review 2026-11-28 M-06): every manifest
//! entry carries `record_hash = SHA-256(nonce || ct)` of its record, so a record can be
//! replaced only by its own bytes (02 guarantee 6 without resting on stamps).
//!
//! Below version 4 the manifest identifies a record by `(id, modified_at)` alone, and two
//! records with different content can share a pair: after two devices each merged a
//! different version of the other's file (M-06), on an item whose stamp is ahead of both
//! clocks, across three devices (bug hunt 2026-11-27 N7), after two local edits in the same
//! millisecond, and at `u64::MAX`. Each of those is a script below ([`Collision`]); every
//! one is run on a version 4 vault, where the spliced file is `Tampered(Manifest)` on every
//! unlock path, and on a version 3 vault, where it still opens. The second half is pinned
//! on purpose: it is the documented reason for the version bump (02 guarantee 6 "in files
//! below 4 that case remains open").
//!
//! Every verdict is taken on the password path and, with feature `sync`, on the vault-key
//! path (`unlock_with_key`, what vault-sync's watcher uses).

mod common;

use ciborium::Value;
use common::*;
use vault_core::format::{RECORD_HASH_VERSION, VaultFile, encode_item_plain};
use vault_core::{
    ExposeSecret, FORMAT_VERSION, Field, FieldKind, Item, LockedVault, TamperKind, UnlockedVault,
    Uuid, VaultError,
};

const V3_BASIC: &[u8] = include_bytes!("fixtures/v3-basic.vault");
const V3_META: &[u8] = include_bytes!("fixtures/v3-meta.vault");
const V4_BASIC: &[u8] = include_bytes!("fixtures/v4-basic.vault");
const V4_META: &[u8] = include_bytes!("fixtures/v4-meta.vault");
const V5_HISTORY: &[u8] = include_bytes!("fixtures/v5-history.vault");
const V5_META: &[u8] = include_bytes!("fixtures/v5-meta.vault");

fn dev_a() -> Uuid {
    Uuid::from_u128(0x0A)
}

fn dev_b() -> Uuid {
    Uuid::from_u128(0x0B)
}

fn dev_c() -> Uuid {
    Uuid::from_u128(0x0C)
}

fn manifest() -> VaultError {
    VaultError::Tampered(TamperKind::Manifest)
}

fn item(id: Uuid) -> VaultError {
    VaultError::Tampered(TamperKind::Item(id))
}

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

/// The verdict of every unlock path this build has on `bytes`: the password, and with
/// feature `sync` the vault key of `holder` (a vault of the same key as the file).
fn verdicts(bytes: &[u8], holder: &UnlockedVault) -> Vec<(&'static str, Result<(), VaultError>)> {
    let by_password = LockedVault::parse(bytes).and_then(|l| l.unlock(&pw()));
    #[allow(unused_mut)]
    let mut out = vec![("password", by_password.map(drop))];
    #[cfg(feature = "sync")]
    out.push((
        "key",
        LockedVault::parse(bytes)
            .and_then(|l| l.unlock_with_key(&holder.export_vault_key(), device()))
            .map(drop),
    ));
    let _ = holder;
    out
}

fn assert_refused(bytes: &[u8], holder: &UnlockedVault, expected: VaultError, what: &str) {
    for (path, verdict) in verdicts(bytes, holder) {
        assert_eq!(verdict, Err(expected.clone()), "{what}: {path} path");
    }
}

fn assert_opens(bytes: &[u8], holder: &UnlockedVault, what: &str) {
    for (path, verdict) in verdicts(bytes, holder) {
        assert_eq!(verdict, Ok(()), "{what}: {path} path");
    }
}

fn open_as(bytes: &[u8], device: Uuid) -> UnlockedVault {
    let mut v = unlock(bytes).expect("file opens");
    v.set_device_id(device);
    v
}

fn value(v: &UnlockedVault, id: Uuid, field: &str) -> String {
    let item = v.get(id).expect("item");
    item.field(field)
        .expect("field")
        .value
        .expose_secret()
        .clone()
}

// ---------------------------------------------------------------------------------------
// Collisions: two files, one item, the same `(id, modified_at)`, different content
// ---------------------------------------------------------------------------------------

/// Two saved files of the same vault key that hold different records of `id` under one
/// `(id, modified_at)` pair. `ours` is the file an attacker edits (its device's current
/// one); `theirs` is where the other record comes from.
struct Collision {
    ours: Vec<u8>,
    theirs: Vec<u8>,
    id: Uuid,
    /// The pair's stamp, as the script predicts it.
    stamp: u64,
    /// A second item whose title in `ours` is newer than in `theirs`, to show that the
    /// spliced file is otherwise current.
    other: Uuid,
}

/// The common ancestor: `base` as device A with a "Bank" login (username and password
/// stamped `at`) and an unrelated note, and the same file opened as device B.
fn ancestor(mut base: UnlockedVault, at: u64) -> (UnlockedVault, UnlockedVault, Uuid, Uuid) {
    base.set_device_id(dev_a());
    let mut bank = Item::new("Bank", dev_a(), at);
    bank.fields = vec![
        Field::new("username", FieldKind::Text, secret("alice"), at),
        Field::new("password", FieldKind::Password, secret("old-password"), at),
    ];
    let id = base.insert(bank, at);
    let other = base.insert(Item::new("Unrelated", dev_a(), 1), 1);
    let b = open_as(&base.serialize(), dev_b());
    (base, b, id, other)
}

fn field_id(v: &UnlockedVault, id: Uuid, name: &str) -> Uuid {
    v.get(id).unwrap().field(name).unwrap().id
}

/// The reviewer's reproduction (security review 2026-11-28, appendix A). A edits the
/// username at 8 s and saves; B, which has not seen that file, marks the item favourite at
/// 10 s; A changes the password at 9 s; A merges B's file and B merges A's FIRST file. Both
/// results are records neither input held, so both are stamped `max + 1 = 10001` (03 §5,
/// unchanged), with different content.
fn m06(base: UnlockedVault) -> Collision {
    let (mut a, mut b, id, other) = ancestor(base, 1);
    let (user, pass) = (field_id(&a, id, "username"), field_id(&a, id, "password"));
    a.set_field(id, user, secret("alice@example.com"), 8_000)
        .unwrap();
    let f_a1 = a.serialize();
    b.update(id, 10_000, |i| i.favorite = true).unwrap();
    let f_b1 = b.serialize();
    a.set_field(id, pass, secret("NEW-password"), 9_000)
        .unwrap();
    a.update(other, 11_000, |i| {
        i.title = "Unrelated, edited later on A".into()
    })
    .unwrap();

    a.merge_from(&unlock(&f_b1).unwrap()).unwrap();
    b.merge_from(&unlock(&f_a1).unwrap()).unwrap();
    Collision {
        ours: a.serialize(),
        theirs: b.serialize(),
        id,
        stamp: 10_001,
        other,
    }
}

/// The route that needs no interleaving: an item stamped ahead of both clocks gets
/// `prev + 1` on every local write, so one edit on each device collides at once.
fn clock_ahead(base: UnlockedVault) -> Collision {
    const AHEAD: u64 = 9_000_000_000_000;
    let (mut a, mut b, id, other) = ancestor(base, AHEAD);
    let pass = field_id(&a, id, "password");
    a.set_field(id, pass, secret("NEW-password"), 1_800_000_000_000)
        .unwrap();
    a.update(other, 1_800_000_000_001, |i| {
        i.title = "Unrelated, edited later on A".into();
    })
    .unwrap();
    b.update(id, 1_800_000_000_500, |i| i.favorite = true)
        .unwrap();
    Collision {
        ours: a.serialize(),
        theirs: b.serialize(),
        id,
        stamp: AHEAD + 1,
        other,
    }
}

/// Bug hunt 2026-11-27 N7: a merge on A stamps `max + 1`, a pair that a third device,
/// which took part in nothing, uses for an ordinary local edit.
fn three_devices(base: UnlockedVault) -> Collision {
    let (mut a, mut b, id, other) = ancestor(base, 1);
    let mut c = open_as(&a.serialize(), dev_c());
    let (user, pass) = (field_id(&a, id, "username"), field_id(&a, id, "password"));
    a.set_field(id, pass, secret("NEW-password"), 4_000)
        .unwrap();
    a.update(other, 4_500, |i| {
        i.title = "Unrelated, edited later on A".into()
    })
    .unwrap();
    b.set_field(id, user, secret("alice@example.com"), 5_000)
        .unwrap();
    a.merge_from(&unlock(&b.serialize()).unwrap()).unwrap();
    c.update(id, 5_001, |i| i.favorite = true).unwrap();
    Collision {
        ours: a.serialize(),
        theirs: c.serialize(),
        id,
        stamp: 5_001,
        other,
    }
}

/// Two devices edit the same item in the same millisecond.
fn same_millisecond(base: UnlockedVault) -> Collision {
    let (mut a, mut b, id, other) = ancestor(base, 1);
    let pass = field_id(&a, id, "password");
    a.set_field(id, pass, secret("NEW-password"), 7_000)
        .unwrap();
    a.update(other, 7_001, |i| {
        i.title = "Unrelated, edited later on A".into()
    })
    .unwrap();
    b.update(id, 7_000, |i| i.favorite = true).unwrap();
    Collision {
        ours: a.serialize(),
        theirs: b.serialize(),
        id,
        stamp: 7_000,
        other,
    }
}

/// An item at `u64::MAX` cannot advance: `max(now, prev + 1)` saturates, so every later
/// write of it keeps the pair, and the device's own earlier record is the one that fits.
fn saturated(base: UnlockedVault) -> Collision {
    let (mut a, _, id, other) = ancestor(base, u64::MAX);
    let earlier = a.serialize();
    let pass = field_id(&a, id, "password");
    a.set_field(id, pass, secret("NEW-password"), 9_000)
        .unwrap();
    a.update(other, 9_001, |i| {
        i.title = "Unrelated, edited later on A".into()
    })
    .unwrap();
    Collision {
        ours: a.serialize(),
        theirs: earlier,
        id,
        stamp: u64::MAX,
        other,
    }
}

/// Run `script` on a fresh version 4 vault and on a version 3 one, check that it produced
/// what it promises (one pair, two contents), and then splice in both directions.
fn check_collision(name: &str, script: fn(UnlockedVault) -> Collision) {
    for (version, base) in [
        (FORMAT_VERSION, new_vault()),
        (4, v4_vault()),
        (3, v3_vault()),
    ] {
        let what = format!("{name}, version {version}");
        let c = script(base);
        assert_eq!(&c.ours[4..6], &version.to_be_bytes(), "{what}");
        assert_eq!(&c.theirs[4..6], &version.to_be_bytes(), "{what}");
        let (ours, theirs) = (unlock(&c.ours).unwrap(), unlock(&c.theirs).unwrap());
        let (mine, other) = (ours.get(c.id).unwrap(), theirs.get(c.id).unwrap());
        assert_eq!(
            (mine.modified_at, other.modified_at),
            (c.stamp, c.stamp),
            "{what}: both records carry the same stamp"
        );
        assert_ne!(
            encode_item_plain(mine).to_vec(),
            encode_item_plain(other).to_vec(),
            "{what}: with different content"
        );
        assert_eq!(value(&ours, c.id, "password"), "NEW-password", "{what}");
        assert_eq!(value(&theirs, c.id, "password"), "old-password", "{what}");

        let spliced = splice(&c.ours, &c.theirs, c.id);
        let reverse = splice(&c.theirs, &c.ours, c.id);
        if version >= RECORD_HASH_VERSION {
            assert_refused(&spliced, &ours, manifest(), &what);
            assert_refused(&reverse, &theirs, manifest(), &format!("{what}, reverse"));
            assert_opens(&c.ours, &ours, &what);
            assert_opens(&c.theirs, &theirs, &what);
        } else {
            // Below version 4 the splice is not detected (M-06): the file opens on every
            // path, one item is the other device's, everything else is current.
            assert_opens(&spliced, &ours, &format!("{what}: the splice"));
            assert_opens(&reverse, &theirs, &format!("{what}: the reverse splice"));
            let v = unlock(&spliced).unwrap();
            assert_eq!(value(&v, c.id, "password"), "old-password", "{what}");
            assert_eq!(
                v.get(c.other).unwrap().title,
                "Unrelated, edited later on A",
                "{what}: the rest of the file is current"
            );
        }
    }
}

#[test]
fn m06_two_merges_of_different_versions_share_a_pair_v4_refuses_the_splice_v3_opens_it() {
    check_collision("M-06", m06);
}

#[test]
fn clock_ahead_item_collides_on_every_local_write_v4_refuses_the_splice() {
    check_collision("clock ahead", clock_ahead);
}

#[test]
fn n7_three_device_pair_reuse_v4_refuses_the_splice() {
    check_collision("N7", three_devices);
}

#[test]
fn same_millisecond_local_edits_v4_refuses_the_splice() {
    check_collision("same millisecond", same_millisecond);
}

#[test]
fn u64_max_saturation_v4_refuses_the_devices_own_earlier_record() {
    check_collision("u64::MAX", saturated);
}

/// "A record can be replaced only by itself": even the same vault saved twice, with not a
/// byte of content changed, yields records that do not fit each other's manifest (fresh
/// nonces, so other hashes). On version 3 the two files' records are interchangeable.
#[test]
fn a_record_of_a_second_save_of_the_same_vault_does_not_fit_the_first_under_v4() {
    for (version, mut v) in [
        (FORMAT_VERSION, new_vault()),
        (4, v4_vault()),
        (3, v3_vault()),
    ] {
        populate(&mut v, 2);
        let (first, second) = (v.serialize(), v.serialize());
        for id in v.items().map(|i| i.id) {
            let spliced = splice(&first, &second, id);
            if version >= RECORD_HASH_VERSION {
                assert_refused(&spliced, &v, manifest(), "second save");
            } else {
                assert_opens(&spliced, &v, "version 3: same pair, same content");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// The tamper map of 02 (guarantees 4 to 7) and 01 §4, on version 4 files, on every path
// ---------------------------------------------------------------------------------------

/// A fresh vault with three items, saved, and the vault that wrote it. It is at the
/// current version, 5, which binds exactly what version 4 binds (format 5 changes the
/// encrypted item payload only); [`fresh_at_4`] is the same at version 4 itself.
fn fresh() -> (Vec<u8>, UnlockedVault) {
    let mut v = new_vault();
    populate(&mut v, 3);
    let bytes = v.serialize();
    assert_eq!(&bytes[4..6], &FORMAT_VERSION.to_be_bytes());
    (bytes, v)
}

fn fresh_at_4() -> (Vec<u8>, UnlockedVault) {
    let mut v = v4_vault();
    populate(&mut v, 3);
    let bytes = v.serialize();
    assert_eq!(&bytes[4..6], &[0, 4]);
    (bytes, v)
}

/// Files from version 4 on: saved by this build at 5 and at 4, and the committed ones.
fn v4_files() -> Vec<(&'static str, Vec<u8>, UnlockedVault)> {
    let ((bytes, v), (bytes_4, v_4)) = (fresh(), fresh_at_4());
    vec![
        ("fresh", bytes, v),
        ("fresh at 4", bytes_4, v_4),
        ("v4-basic", V4_BASIC.to_vec(), unlock(V4_BASIC).unwrap()),
        ("v4-meta", V4_META.to_vec(), unlock(V4_META).unwrap()),
        (
            "v5-history",
            V5_HISTORY.to_vec(),
            unlock(V5_HISTORY).unwrap(),
        ),
        ("v5-meta", V5_META.to_vec(), unlock(V5_META).unwrap()),
    ]
}

#[test]
fn every_tamper_kind_is_unchanged_on_version_4() {
    for (name, bytes, v) in v4_files() {
        assert_opens(&bytes, &v, name);
        let file = VaultFile::parse(&bytes).unwrap();
        let last = file.items.len() - 1;
        let id = file.items[last].id;

        // Guarantee 4: a flipped byte in a ciphertext, a nonce or the stamp is the item.
        for (what, edit) in [
            (
                "ct, first byte",
                (|r| r.ct[0] ^= 1) as fn(&mut vault_core::format::ItemRecord),
            ),
            ("ct, tag", |r| *r.ct.last_mut().unwrap() ^= 0x80),
            ("nonce", |r| r.nonce[23] ^= 1),
            ("modified_at", |r| r.modified_at += 1),
        ] {
            let tampered = rewrite(&bytes, |f| edit(&mut f.items[last]));
            assert_refused(&tampered, &v, item(id), &format!("{name}: {what}"));
        }

        // Guarantee 5: a dropped record, and a duplicated one.
        let dropped = rewrite(&bytes, |f| {
            f.items.remove(last);
        });
        // With one record the key path has nothing left to authenticate the key with and
        // reports its documented residual (`WrongPassword`); the password path names it.
        if last > 0 {
            assert_refused(&dropped, &v, manifest(), &format!("{name}: dropped"));
        } else {
            assert_eq!(unlock(&dropped).unwrap_err(), manifest(), "{name}: dropped");
        }
        let doubled = rewrite(&bytes, |f| f.items.push(f.items[last].clone()));
        assert_refused(&doubled, &v, manifest(), &format!("{name}: doubled"));

        // Guarantee 6: an older record of the same item, from before an edit (another
        // stamp) and from an earlier save of the same state (the same stamp).
        let mut newer = open_as(&bytes, device());
        let earlier_save = newer.serialize();
        newer
            .update(id, 1_900_000_000_000, |i| i.favorite = !i.favorite)
            .unwrap();
        let current = newer.serialize();
        for (what, donor) in [
            ("before the edit", &bytes),
            ("an earlier save", &earlier_save),
        ] {
            let rolled_back = splice(&current, donor, id);
            assert_refused(&rolled_back, &newer, manifest(), &format!("{name}: {what}"));
        }
        let same_state = splice(&bytes, &earlier_save, id);
        assert_refused(&same_state, &v, manifest(), &format!("{name}: same stamp"));

        // Guarantee 7: a record moved in from another vault.
        let mut foreign = new_vault();
        populate(&mut foreign, 1);
        let alien = VaultFile::parse(&foreign.serialize()).unwrap().items[0].clone();
        let moved = rewrite(&bytes, |f| {
            let (id, modified_at) = (f.items[last].id, f.items[last].modified_at);
            f.items[last] = alien.clone();
            f.items[last].id = id;
            f.items[last].modified_at = modified_at;
        });
        assert_refused(&moved, &v, item(id), &format!("{name}: foreign record"));

        // 01 §4: header edits and manifest-record keys are the manifest's, record-level
        // keys the item's.
        type Edit = fn(&mut VaultFile);
        let header_edits: [(&str, Edit); 6] = [
            ("created_at", |f| f.header.created_at += 1),
            ("header key", |f| {
                f.header.extras.push((t("x_injected"), Value::Null))
            }),
            ("kdf key", |f| {
                f.header.kdf_extras.push((t("x_kdf2"), Value::Null))
            }),
            ("stamp", |f| {
                f.header.slots_modified_at = Some(f.header.slots_modified_at.unwrap() + 1);
            }),
            ("stamp stripped", |f| {
                f.header.slots_modified_at = None;
                f.header.slots_device_id = None;
            }),
            ("manifest key", |f| {
                f.manifest.extras.push((t("x_man2"), Value::Null))
            }),
        ];
        for (what, edit) in header_edits {
            let tampered = rewrite(&bytes, edit);
            assert_refused(&tampered, &v, manifest(), &format!("{name}: {what}"));
        }
        let record_key = rewrite(&bytes, |f| {
            f.items[last].extras.push((t("x_rec2"), Value::Null))
        });
        assert_refused(&record_key, &v, item(id), &format!("{name}: record key"));
        if !file.items[last].extras.is_empty() {
            let removed = rewrite(&bytes, |f| f.items[last].extras.clear());
            assert_refused(&removed, &v, item(id), &format!("{name}: key removed"));
            let altered = rewrite(&bytes, |f| f.items[last].extras[0].1 = Value::Null);
            assert_refused(&altered, &v, item(id), &format!("{name}: key altered"));
        }
        // The record order is not bound (records are compared as a sorted set, 01 §4).
        let reversed = rewrite(&bytes, |f| f.items.reverse());
        assert_opens(&reversed, &v, &format!("{name}: record order"));
    }
}

/// A slot edit on the password path trips over the slot first (01 §7: `WrongPassword`);
/// the key path, which unwraps no slot, names the header.
#[test]
fn a_slot_edit_in_a_v4_file_is_wrong_password_by_password_and_manifest_by_key() {
    let (bytes, v) = fresh();
    let tampered = rewrite(&bytes, |f| {
        f.header.slots[0].as_key_mut().unwrap().nonce[0] ^= 1;
    });
    for (path, verdict) in verdicts(&tampered, &v) {
        let expected = match path {
            "password" => VaultError::WrongPassword,
            _ => manifest(),
        };
        assert_eq!(verdict, Err(expected), "{path}");
    }
}

/// The order of the two version 4 checks: every record hash is compared before any digest
/// of unknown keys, so a swapped record is the manifest's even when a later record also
/// had a key planted on it; with only the keys touched it is that item's.
#[test]
fn a_record_hash_mismatch_is_reported_before_a_key_digest_mismatch() {
    let (bytes, v) = fresh();
    let again = v.serialize();
    let file = VaultFile::parse(&bytes).unwrap();
    let (first, last) = (file.items[0].id, file.items[2].id);
    let both = rewrite(&splice(&bytes, &again, last), |f| {
        f.items[0].extras.push((t("x"), Value::Null));
    });
    assert_refused(&both, &v, manifest(), "hash on a later record wins");
    let keys_only = rewrite(&bytes, |f| f.items[0].extras.push((t("x"), Value::Null)));
    assert_refused(&keys_only, &v, item(first), "keys only");
}

// ---------------------------------------------------------------------------------------
// The entry shape is the file's version's
// ---------------------------------------------------------------------------------------

fn malformed(verdict: &Result<(), VaultError>) -> bool {
    matches!(verdict, Err(VaultError::Malformed(_)))
}

/// A manifest whose entries do not have the shape of the file's version can only come from
/// a writer that holds the vault key (the manifest is sealed). It is `Malformed`: a
/// version 4 entry without a hash, a four-element entry below version 4, and (as before) a
/// three-element entry below version 3.
#[test]
fn a_manifest_entry_of_another_versions_shape_is_malformed() {
    let hash = [0xA5; 32];
    // Version 4, an entry with two elements (the shape of versions 1 to 3).
    for (name, bytes, v) in v4_files() {
        let two = reseal_entries(&bytes, |entries| {
            entries[0].record_hash = None;
            entries[0].extras_digest = None;
        });
        for (path, verdict) in verdicts(&two, &v) {
            assert!(malformed(&verdict), "{name}, two elements: {path}");
        }
        // The right shape with the wrong hash is not structural: the manifest is broken.
        let wrong = reseal_entries(&bytes, |entries| entries[0].record_hash = Some(hash));
        assert_refused(&wrong, &v, manifest(), &format!("{name}: wrong hash"));
        // And resealed as it was, it opens (the helper itself is sound).
        assert_opens(&reseal_entries(&bytes, |_| ()), &v, name);
    }
    // Version 3, an entry with four elements (only version 4 has those).
    for (name, bytes) in [("v3-basic", V3_BASIC), ("v3-meta", V3_META)] {
        let v = unlock(bytes).unwrap();
        let four = reseal_entries(bytes, |entries| {
            entries[0].record_hash = Some(hash);
            entries[0].extras_digest = Some(hash);
        });
        for (path, verdict) in verdicts(&four, &v) {
            assert!(malformed(&verdict), "{name}, four elements: {path}");
        }
        assert_opens(&reseal_entries(bytes, |_| ()), &v, name);
    }
    // Versions 1 and 2: three elements (a digest no writer of those versions emits) and
    // four. `stamped_v1_bytes` is empty, so it gets an item first.
    let mut v1 = unlock(&stamped_v1_bytes()).unwrap();
    v1.set_device_id(device());
    populate(&mut v1, 1);
    let v2 = unlock(include_bytes!("fixtures/v2-basic.vault")).unwrap();
    for (name, v) in [("v1", v1), ("v2", v2)] {
        let bytes = v.serialize();
        for (shape, record_hash) in [("three", None), ("four", Some(hash))] {
            let odd = reseal_entries(&bytes, |entries| {
                entries[0].record_hash = record_hash;
                entries[0].extras_digest = Some(hash);
            });
            for (path, verdict) in verdicts(&odd, &v) {
                assert!(malformed(&verdict), "{name}, {shape} elements: {path}");
            }
        }
    }
}

/// The ambiguous shape. `[id, modified_at, <32 bytes>]` is a version 3 entry with a digest
/// of unknown keys and also a version 4 entry with a record hash. The file's version
/// decides, and a key holder who writes the other version's meaning gets the other
/// version's verdict, never an open file:
///
/// - in a version 4 file, the digest of the record's keys in third place is read as the
///   record hash and does not match the record: `Tampered(Manifest)`;
/// - in a version 3 file, a record hash in third place is read as a digest of unknown
///   keys the record does not have (or other keys than it has): `Tampered(Item(id))`.
#[test]
fn a_three_element_entry_is_read_by_the_files_own_version() {
    let v = unlock(V4_META).unwrap();
    let as_v3 = reseal_entries(V4_META, |entries| {
        entries[0].record_hash = entries[0].extras_digest.take();
    });
    assert_refused(&as_v3, &v, manifest(), "v4 file, v3 meaning");

    for (name, bytes) in [("v3-basic", V3_BASIC), ("v3-meta", V3_META)] {
        let v = unlock(bytes).unwrap();
        let file = VaultFile::parse(bytes).unwrap();
        let record = &file.items[0];
        let hash = vault_core::format::record_hash(4, &record.nonce, &record.ct).unwrap();
        let as_v4 = reseal_entries(bytes, |entries| {
            assert_eq!(entries[0].id, record.id);
            entries[0].extras_digest = Some(hash);
        });
        assert_refused(&as_v4, &v, item(record.id), &format!("{name}, v4 meaning"));
    }
}

/// The reason the ambiguity is harmless without a key: the prefix version is in the AAD
/// of every slot, every item record and the manifest, so a file relabelled as another
/// version opens nothing. A version 4 file relabelled 3 (or 2, or 1) and a version 3 file
/// relabelled 4 are `WrongPassword` on the password path (the slot fails first, 01 §7) and
/// `WrongPassword` on the key path too: the first record fails, the manifest probe fails
/// under the relabelled AAD, and "nothing authenticates under this key" is the 2026-11-21
/// L1 rule. Above `FORMAT_VERSION` it is `UnsupportedVersion`.
#[test]
fn a_relabelled_file_opens_nothing_on_any_path() {
    let (fresh_bytes, fresh_vault) = fresh();
    let mut files = v4_files();
    files.push(("fresh", fresh_bytes, fresh_vault));
    files.push(("empty", new_vault().serialize(), new_vault()));
    files.push(("empty v4", v4_vault().serialize(), v4_vault()));
    files.push(("v3-basic", V3_BASIC.to_vec(), unlock(V3_BASIC).unwrap()));
    files.push(("v3-meta", V3_META.to_vec(), unlock(V3_META).unwrap()));
    let mut saved_v3 = v3_vault();
    populate(&mut saved_v3, 2);
    files.push(("saved v3", saved_v3.serialize(), saved_v3));
    for (name, bytes, holder) in &files {
        // The empty vault's holder is another vault: any key gives the same verdict there.
        let own = u16::from_be_bytes([bytes[4], bytes[5]]);
        for version in (1..=FORMAT_VERSION).filter(|v| *v != own) {
            let relabelled = relabel(bytes, version);
            let locked = LockedVault::parse(&relabelled)
                .unwrap_or_else(|e| panic!("{name} as {version}: {e}"));
            assert_eq!(locked.header().format_version, version);
            assert_refused(
                &relabelled,
                holder,
                VaultError::WrongPassword,
                &format!("{name} relabelled {version}"),
            );
        }
        let next = FORMAT_VERSION + 1;
        assert_eq!(
            LockedVault::parse(&relabel(bytes, next)).unwrap_err(),
            VaultError::UnsupportedVersion(next),
            "{name}"
        );
    }
}

// ---------------------------------------------------------------------------------------
// Saves, upgrades and merges across versions
// ---------------------------------------------------------------------------------------

fn hashes(bytes: &[u8]) -> Vec<bool> {
    manifest_entries(&manifest_key(bytes), bytes)
        .iter()
        .map(|e| e.record_hash.is_some())
        .collect()
}

/// A plain save never changes a file's version, so it never changes its entry shape:
/// every older fixture is written back without hashes; a version 4 one with them.
#[test]
fn a_plain_save_keeps_the_entry_shape_of_the_files_version() {
    for (bytes, version) in [
        (&include_bytes!("fixtures/v1-basic.vault")[..], 1u16),
        (include_bytes!("fixtures/v2-basic.vault"), 2),
        (V3_BASIC, 3),
        (V3_META, 3),
        (V4_BASIC, 4),
        (V4_META, 4),
    ] {
        let mut v = unlock(bytes).unwrap();
        v.set_device_id(device());
        let id = v.items().next().unwrap().id;
        v.update(id, 1_900_000_000_000, |i| i.favorite = !i.favorite)
            .unwrap();
        let saved = v.serialize();
        assert_eq!(&saved[4..6], &version.to_be_bytes());
        let with_hash = hashes(&saved);
        assert!(!with_hash.is_empty());
        assert!(
            with_hash.iter().all(|h| *h == (version >= 4)),
            "version {version}: {with_hash:?}"
        );
        assert_opens(&saved, &v, "saved");
    }
}

/// `upgrade_format` moves every older version to 4 under the contract it had for 3 (01
/// §9): password slots re-wrapped, every other slot dropped, the header stamped; from below
/// 3 the unauthenticated unknown keys are gone (the unlock dropped them); from 3 nothing
/// else is dropped. The saved file hashes every record and opens on every path, the old
/// file's records do not fit it, and a second call is a no-op.
#[test]
fn upgrade_format_moves_every_older_version_to_the_current_one() {
    let kek = vault_core::SecretVec::new(vec![7u8; 32]);
    for (name, bytes) in [
        ("v1-basic", &include_bytes!("fixtures/v1-basic.vault")[..]),
        ("v1-forward", include_bytes!("fixtures/v1-forward.vault")),
        ("v2-basic", include_bytes!("fixtures/v2-basic.vault")),
        ("v3-basic", V3_BASIC),
        ("v3-meta", V3_META),
        ("v4-basic", V4_BASIC),
        ("v4-meta", V4_META),
    ] {
        let before = VaultFile::parse(bytes).unwrap();
        let from = before.header.format_version;
        let mut v = open_as(bytes, device());
        let enclave = v.add_enclave_slot(&kek, 1_900_000_000_000);
        let old_file = v.serialize();
        let old = unlock(&old_file).unwrap();

        v.upgrade_format(&pw(), 1_900_000_000_100).unwrap();
        assert_eq!(v.header().format_version, FORMAT_VERSION, "{name}");
        // One past the enrolment's stamp, not the clock passed in (2026-12-21).
        assert_eq!(v.header().slots_modified_at, Some(1_900_000_000_001));
        assert_eq!(v.header().slots_device_id, Some(device()));
        assert!(
            v.slots()
                .all(|(id, kind)| kind == vault_core::SlotKind::Password && id != enclave),
            "{name}: only password slots are left"
        );
        let saved = v.serialize();
        let after = VaultFile::parse(&saved).unwrap();
        assert_eq!(&saved[4..6], &FORMAT_VERSION.to_be_bytes(), "{name}");
        assert!(hashes(&saved).iter().all(|h| *h), "{name}");
        assert_opens(&saved, &v, name);
        // To 5 every value and entry gets its id; nothing else of an item changes.
        assert_vault_content_eq(&old, &unlock(&saved).unwrap());
        assert_vaults_eq(&v, &unlock(&saved).unwrap());
        assert_eq!(after.header.vault_id, before.header.vault_id);
        assert_eq!(after.header.created_at, before.header.created_at);

        // What survives of the unknown plaintext keys: everything from 3, nothing from
        // below (the password slot is the last slot of every one of these fixtures).
        let slot_keys = |f: &VaultFile| {
            let slot = f.header.slots.last().unwrap().as_key().unwrap();
            slot.extras.clone()
        };
        let record_keys =
            |f: &VaultFile| -> Vec<_> { f.items.iter().map(|r| r.extras.clone()).collect() };
        if from >= 3 {
            assert_eq!(after.header.extras, before.header.extras, "{name}");
            assert_eq!(after.header.kdf_extras, before.header.kdf_extras, "{name}");
            assert_eq!(slot_keys(&after), slot_keys(&before), "{name}");
            assert_eq!(after.manifest.extras, before.manifest.extras, "{name}");
            assert_eq!(record_keys(&after), record_keys(&before), "{name}");
        } else {
            assert!(after.header.extras.is_empty(), "{name}");
            assert!(after.header.kdf_extras.is_empty(), "{name}");
            assert!(slot_keys(&after).is_empty(), "{name}");
            assert!(after.manifest.extras.is_empty(), "{name}");
            assert!(record_keys(&after).iter().all(Vec::is_empty), "{name}");
        }

        // The old version's records were sealed under the old version's AAD.
        let id = after.items[0].id;
        assert_refused(&splice(&saved, &old_file, id), &v, item(id), name);
        // The old password slot and the enclave slot do not open the upgraded file.
        assert!(matches!(
            LockedVault::parse(&saved).unwrap().unlock_with_kek(enclave, &kek),
            Err(VaultError::Malformed(m)) if m.contains("no such slot")
        ));
        let header = v.header().clone();
        assert_eq!(v.upgrade_format(&secret("anything"), u64::MAX), Ok(()));
        assert_eq!(v.header(), &header, "{name}: already at 4");
    }
}

/// Between versions the header with the greater version wins as before (03 §5), so a
/// version 3 vault that merges an upgraded peer takes the peer's version and its next save
/// hashes every record; the upgraded side keeps its header. Since 2026-12-19 the upgrade
/// lands on 5, so this pair is merged by the format 5 rules and ends at 5; the same script
/// against a peer at 4 (the upgrade of the previous build, merged by the frozen rules) is
/// the in-crate `format5_tests::a_version_3_copy_merging_one_upgraded_to_4_...`. The
/// restamp is the same in both: a record neither side wrote is stamped `max + 1`.
#[test]
fn a_v3_vault_merging_an_upgraded_peer_takes_its_version_and_writes_hashes() {
    let mut ours = v3_vault();
    let id = ours.items().next().unwrap().id;
    let mut peer = open_as(&ours.serialize(), dev_b());
    peer.upgrade_format(&pw(), 1_900_000_000_000).unwrap();
    peer.update(id, 1_900_000_000_500, |i| i.favorite = true)
        .unwrap();
    // A slot change on the version 3 side stamped after the upgrade: dropped, as ever.
    ours.add_enclave_slot(
        &vault_core::SecretVec::new(vec![9u8; 32]),
        1_950_000_000_000,
    );
    ours.set_field_named(id, "username", secret("ours"), 1_900_000_000_600)
        .unwrap();
    assert!(hashes(&ours.serialize()).iter().all(|h| !h));

    let peer_file = peer.serialize();
    let report = ours.merge_from(&unlock(&peer_file).unwrap()).unwrap();
    assert!(report.header_updated);
    assert_eq!(ours.header().format_version, FORMAT_VERSION);
    assert_eq!(ours.header().slots, peer.header().slots);
    let merged = ours.get(id).unwrap();
    assert_eq!(
        merged.modified_at, 1_900_000_000_601,
        "a record neither side wrote: max + 1, as below version 4"
    );
    assert!(merged.favorite);
    let saved = ours.serialize();
    assert_eq!(&saved[4..6], &FORMAT_VERSION.to_be_bytes());
    assert!(hashes(&saved).iter().all(|h| *h));
    assert_opens(&saved, &ours, "merged");
    assert_refused(&splice(&saved, &peer_file, id), &ours, manifest(), "peer");

    // The other direction: the version 4 side takes the item, keeps its header.
    let mut v4_side = open_as(&peer_file, dev_b());
    let mut v3_side = v3_vault();
    v3_side
        .set_field_named(id, "username", secret("ours"), 1_900_000_000_600)
        .unwrap();
    let report = v4_side.merge_from(&v3_side).unwrap();
    assert!(!report.header_updated);
    assert_eq!(v4_side.header().format_version, FORMAT_VERSION);
    assert_eq!(v4_side.get(id).unwrap().modified_at, 1_900_000_000_601);
    assert!(hashes(&v4_side.serialize()).iter().all(|h| *h));
}

/// The stamps of the M-06 script are the same on both versions: version 4 changed what
/// the manifest says about a record, not when a merge restamps one.
#[test]
fn the_restamp_rule_is_the_same_on_version_3_and_4() {
    let stamps = |base: UnlockedVault| {
        let c = m06(base);
        let (a, b) = (unlock(&c.ours).unwrap(), unlock(&c.theirs).unwrap());
        let (ia, ib) = (a.get(c.id).unwrap(), b.get(c.id).unwrap());
        let fields = |i: &Item| -> Vec<u64> { i.fields.iter().map(|f| f.modified_at).collect() };
        (
            (ia.modified_at, ia.favorite, fields(ia)),
            (ib.modified_at, ib.favorite, fields(ib)),
        )
    };
    let v4 = stamps(v4_vault());
    assert_eq!(v4, stamps(v3_vault()));
    assert_eq!(v4, stamps(new_vault()), "and on 5");
    assert_eq!(v4.0, (10_001, true, vec![8_000, 9_000]));
    assert_eq!(v4.1, (10_001, true, vec![8_000, 1]));
}

/// A whole-body swap: the header of one file with every record and the manifest of
/// another file of the same vault. The manifest binds the whole header (version 3 and up)
/// and, in version 4, every record's bytes, so the result opens only when the two headers
/// have the same content, and then it is, byte for byte, the other file: nothing an
/// attacker did not already have. With headers that differ in anything (a stamp, a slot, a
/// KDF salt, an unknown key, the epoch) it is refused: `Tampered(Manifest)` when the key is
/// the same, `Tampered(Item(id))` when the body is another key's (after a rotation; on the
/// key path with the header's key the first record fails and the manifest probe with it,
/// which is the "wrong key" verdict).
#[test]
fn a_whole_body_swap_opens_only_under_an_equal_header_and_is_then_the_other_file() {
    let body_of = |header: &[u8], body: &[u8]| {
        let donor = VaultFile::parse(body).unwrap();
        rewrite(header, |f| {
            f.items = donor.items.clone();
            f.manifest = donor.manifest.clone();
        })
    };
    for (version, mut v) in [
        (FORMAT_VERSION, new_vault()),
        (4, v4_vault()),
        (3, v3_vault()),
    ] {
        populate(&mut v, 3);
        let first_id = v.items_including_deleted().next().unwrap().id;
        let a_file = v.serialize();
        assert_eq!(&a_file[4..6], &version.to_be_bytes());

        // Equal headers: another save, and a save after an item edit.
        let b_file = v.serialize();
        let swapped = body_of(&a_file, &b_file);
        assert_eq!(swapped, b_file, "version {version}: exactly B's file");
        assert_opens(&swapped, &v, "equal headers");
        v.update(first_id, 1_900_000_000_000, |i| i.favorite = !i.favorite)
            .unwrap();
        let edited = v.serialize();
        assert_eq!(body_of(&a_file, &edited), edited, "version {version}");

        // Headers that differ, same key: each is the manifest's.
        type Change = fn(&mut UnlockedVault);
        let changes: [(&str, Change); 4] = [
            ("enclave slot", |v| {
                v.add_enclave_slot(&vault_core::SecretVec::new(vec![5; 32]), 1_900_000_000_001);
            }),
            ("password change", |v| {
                let mut kdf = vault_core::KdfParams::for_tests();
                kdf.salt = [0x77; 32];
                v.change_password(&pw(), &pw(), kdf, 1_900_000_000_002)
                    .unwrap();
            }),
            ("unknown header key", |v| {
                v.header_extras_mut().push((t("x_later"), Value::Null));
            }),
            ("upgrade", |v| {
                v.upgrade_format(&pw(), 1_900_000_000_003).unwrap()
            }),
        ];
        for (what, change) in changes {
            let mut later = unlock(&edited).unwrap();
            later.set_device_id(device());
            let before = later.header().clone();
            change(&mut later);
            if later.header() == &before {
                continue; // an upgrade of a vault already at the current version
            }
            let later_file = later.serialize();
            let ctx = format!("version {version}: {what}");
            // The old header over the new body, and the new header over the old body.
            let stale_header = body_of(&edited, &later_file);
            let stale_body = body_of(&later_file, &edited);
            if later.header().format_version == version {
                assert_refused(&stale_header, &v, manifest(), &ctx);
                assert_refused(&stale_body, &later, manifest(), &ctx);
            } else {
                // Another version: every AAD differs, the body's records included.
                assert_eq!(unlock(&stale_header).unwrap_err(), item(first_id), "{ctx}");
                assert_eq!(unlock(&stale_body).unwrap_err(), item(first_id), "{ctx}");
            }
        }

        // After a rotation the body is another key's: the header's slot yields the old
        // key, under which no record of the new body authenticates.
        let mut rotated = unlock(&edited).unwrap();
        rotated.set_device_id(device());
        rotated.rotate_vault_key(&pw(), 1_900_000_000_010).unwrap();
        let rotated_file = rotated.serialize();
        for (what, swapped, holder) in [
            ("old header", body_of(&edited, &rotated_file), &v),
            ("rotated header", body_of(&rotated_file, &edited), &rotated),
        ] {
            let ctx = format!("version {version}: rotation, {what}");
            for (path, verdict) in verdicts(&swapped, holder) {
                let expected = match path {
                    "password" => item(first_id),
                    _ => VaultError::WrongPassword,
                };
                assert_eq!(verdict, Err(expected), "{ctx}: {path}");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Every bit of a version 4 file
// ---------------------------------------------------------------------------------------

/// Flip each bit of a small version 4 file in turn and open the result with the vault key
/// (the path that unwraps no slot, so nothing but the manifest and the records stands
/// between a flip and an open vault). No flip opens: every one is a parse error or an
/// authentication failure. Run on a file without unknown keys (three-element entries) and
/// on one with them at every site and an opaque slot (four-element entry).
#[cfg(feature = "sync")]
#[test]
fn no_single_bit_flip_of_a_v4_file_opens_with_the_vault_key() {
    for (name, bytes) in [("v4-basic", V4_BASIC), ("v4-meta", V4_META)] {
        let key = unlock(bytes).unwrap().export_vault_key();
        let open = |b: &[u8]| LockedVault::parse(b)?.unlock_with_key(&key, device());
        assert!(open(bytes).is_ok(), "{name}");
        let mut kinds = std::collections::BTreeMap::<&str, usize>::new();
        let mut flipped = bytes.to_vec();
        for bit in 0..bytes.len() * 8 {
            flipped[bit / 8] ^= 1 << (bit % 8);
            let kind = match open(&flipped) {
                Ok(_) => panic!("{name}: flipping bit {bit} (byte {}) opens", bit / 8),
                Err(VaultError::Tampered(TamperKind::Manifest)) => "manifest",
                Err(VaultError::Tampered(_)) => "item",
                Err(VaultError::WrongPassword) => "wrong key",
                Err(VaultError::Malformed(_)) => "malformed",
                Err(_) => "prefix",
            };
            *kinds.entry(kind).or_default() += 1;
            flipped[bit / 8] ^= 1 << (bit % 8);
        }
        assert_eq!(flipped, bytes);
        // Every class of verdict occurs: the sweep reached the prefix, the header, the
        // records and the manifest.
        for kind in ["manifest", "item", "malformed", "prefix"] {
            assert!(
                kinds.contains_key(kind),
                "{name}: no {kind} verdict in {kinds:?}"
            );
        }
    }
}
