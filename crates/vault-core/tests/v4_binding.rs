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
use vault_core::format::{VaultFile, encode_item_plain_for};
use vault_core::{
    ExposeSecret, FORMAT_VERSION, Field, FieldKind, Item, LockedVault, TamperKind, UnlockedVault,
    Uuid, VaultError,
};

/// Two genuine version 3 files. This build no longer reads them (2026-12-23): they are
/// here as refused inputs, and relabelled 5 as files that parse and open nothing.
const V3_BASIC: &[u8] = include_bytes!("fixtures/v3-basic.vault");
const V3_META: &[u8] = include_bytes!("fixtures/v3-meta.vault");
/// `v3-meta` upgraded to 5: the same vault and the same vault key.
const V5_FROM_V3_META: &[u8] = include_bytes!("fixtures/v5-from-v3-meta.vault");
const V5_HISTORY: &[u8] = include_bytes!("fixtures/v5-history.vault");
const V5_META: &[u8] = include_bytes!("fixtures/v5-meta.vault");
/// `v4-basic` and `v4-meta` upgraded to 5 (`tests/fixtures_v5.rs`): the files at 5 the tests
/// of the inherited tamper map read where they read those two until 2026-12-22.
const V5_FROM_V4_BASIC: &[u8] = include_bytes!("fixtures/v5-from-v4-basic.vault");
const V5_FROM_V4_META: &[u8] = include_bytes!("fixtures/v5-from-v4-meta.vault");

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
    }
}

/// The payload at `version` of `item` without its format 5 ids (each written under the id
/// derived from its content): what the item holds apart from them. The payload below 5
/// until 2026-12-23, which writes no id.
fn content(version: u16, item: &Item) -> Vec<u8> {
    let mut bare = item.clone();
    for f in &mut bare.fields {
        (f.rev, f.prior) = (None, Vec::new());
    }
    bare.history.iter_mut().for_each(|h| h.rev = None);
    bare.removed_history_ids.clear();
    encode_item_plain_for(version, &bare).to_vec()
}

/// Run `script` on a fresh version 4 vault and on a version 3 one, check that it produced
/// what it promises (one pair, two contents), and then splice in both directions.
fn check_collision(name: &str, script: fn(UnlockedVault) -> Collision) {
    {
        let (version, base) = (FORMAT_VERSION, new_vault());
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
            content(version, mine),
            content(version, other),
            "{what}: with different content"
        );
        assert_eq!(value(&ours, c.id, "password"), "NEW-password", "{what}");
        assert_eq!(value(&theirs, c.id, "password"), "old-password", "{what}");

        let spliced = splice(&c.ours, &c.theirs, c.id);
        let reverse = splice(&c.theirs, &c.ours, c.id);
        assert_refused(&spliced, &ours, manifest(), &what);
        assert_refused(&reverse, &theirs, manifest(), &format!("{what}, reverse"));
        assert_opens(&c.ours, &ours, &what);
        assert_opens(&c.theirs, &theirs, &what);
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
    {
        let (_version, mut v) = (FORMAT_VERSION, new_vault());
        populate(&mut v, 2);
        let (first, second) = (v.serialize(), v.serialize());
        for id in v.items().map(|i| i.id) {
            let spliced = splice(&first, &second, id);
            assert_refused(&spliced, &v, manifest(), "second save");
        }
    }
}

// ---------------------------------------------------------------------------------------
// The tamper map of 02 (guarantees 4 to 7) and 01 §4, on version 4 files, on every path
// ---------------------------------------------------------------------------------------

/// A fresh vault with three items, saved, and the vault that wrote it. It is at the
/// current version, 5, which binds exactly what version 4 binds (format 5 changes the
/// encrypted item payload only).
fn fresh() -> (Vec<u8>, UnlockedVault) {
    let mut v = new_vault();
    populate(&mut v, 3);
    let bytes = v.serialize();
    assert_eq!(&bytes[4..6], &FORMAT_VERSION.to_be_bytes());
    (bytes, v)
}

/// Files at 5, which bind what version 4 binds: saved by this build, and committed ones.
/// (`v4_files` until 2026-12-22, when it also held a file saved at 4, `v4-basic` and
/// `v4-meta`; those two are here as their upgrades.)
fn files_at_5() -> Vec<(&'static str, Vec<u8>, UnlockedVault)> {
    let (bytes, v) = fresh();
    vec![
        ("fresh", bytes, v),
        (
            "v5-from-v4-basic",
            V5_FROM_V4_BASIC.to_vec(),
            unlock(V5_FROM_V4_BASIC).unwrap(),
        ),
        (
            "v5-from-v4-meta",
            V5_FROM_V4_META.to_vec(),
            unlock(V5_FROM_V4_META).unwrap(),
        ),
        (
            "v5-history",
            V5_HISTORY.to_vec(),
            unlock(V5_HISTORY).unwrap(),
        ),
        ("v5-meta", V5_META.to_vec(), unlock(V5_META).unwrap()),
    ]
}

/// (Named `..._on_version_4` until 2026-12-22, when its files below 5 moved to 5.)
#[test]
fn every_tamper_kind_is_unchanged_on_version_5() {
    for (name, bytes, v) in files_at_5() {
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
    for (name, bytes, v) in files_at_5() {
        let two = reseal_entries_raw(&bytes, |entries| {
            let Value::Array(parts) = &mut entries[0] else {
                panic!("an entry is an array")
            };
            parts.truncate(2);
        });
        for (path, verdict) in verdicts(&two, &v) {
            assert!(malformed(&verdict), "{name}, two elements: {path}");
        }
        // The right shape with the wrong hash is not structural: the manifest is broken.
        let wrong = reseal_entries(&bytes, |entries| entries[0].record_hash = hash);
        assert_refused(&wrong, &v, manifest(), &format!("{name}: wrong hash"));
        // And resealed as it was, it opens (the helper itself is sound).
        assert_opens(&reseal_entries(&bytes, |_| ()), &v, name);
    }
}

/// The ambiguous shape. `[id, modified_at, <32 bytes>]` is a version 3 entry with a digest
/// of unknown keys and also a version 4 entry with a record hash. The file's version
/// decides, and a key holder who writes the other version's meaning gets the other
/// version's verdict, never an open file:
///
/// - in a file from version 4 on, the digest of the record's keys in third place is read as
///   the record hash and does not match the record: `Tampered(Manifest)` (on a file at 5
///   since 2026-12-22, `v5-from-v4-meta`; until then `v4-meta`);
/// - in a version 3 file, a record hash in third place is read as a digest of unknown
///   keys the record does not have (or other keys than it has): `Tampered(Item(id))`.
#[test]
fn a_three_element_entry_is_read_by_the_files_own_version() {
    let v = unlock(V5_FROM_V4_META).unwrap();
    let as_v3 = reseal_entries(V5_FROM_V4_META, |entries| {
        entries[0].record_hash = entries[0].extras_digest.take().unwrap();
    });
    assert_refused(&as_v3, &v, manifest(), "v5 file, v3 meaning");
}

/// The reason the ambiguity is harmless without a key: a file relabelled as another
/// version opens nothing on any path.
///
/// Since 2026-12-23 only version 5 is read (`MIN_FORMAT_VERSION`), so a file at 5
/// relabelled 4, 3, 2, 1 or 0 is refused at parse, `UnsupportedVersion` with its label, as
/// a label above `FORMAT_VERSION` always was; no slot, record or manifest is looked at.
/// (Until then a label of 1 to 4 parsed and the file was `WrongPassword` on both paths,
/// by the rule below.)
///
/// The other direction is still decided by the AADs: a genuine version 3 file relabelled 5
/// parses (the plaintext shapes are the same) and is `WrongPassword` on the password path
/// (the prefix version is in the AAD of every slot, and the slot fails first, 01 §7) and
/// `WrongPassword` on the key path too: the first record fails, the manifest probe fails
/// under the relabelled AAD, and "nothing authenticates under this key" is the 2026-11-21
/// L1 rule. So the three-element entries of a version 3 manifest are never read with the
/// meaning of version 5. The key tried on `v3-meta` is its own: `v5-from-v3-meta` is that
/// file upgraded, and an upgrade keeps the vault key.
#[test]
fn a_relabelled_file_opens_nothing_on_any_path() {
    let (fresh_bytes, fresh_vault) = fresh();
    let mut files = files_at_5();
    files.push(("fresh", fresh_bytes, fresh_vault));
    files.push(("empty", new_vault().serialize(), new_vault()));
    for (name, bytes, holder) in &files {
        // The empty vault's holder is another vault: any key gives the same verdict there.
        let own = u16::from_be_bytes([bytes[4], bytes[5]]);
        assert_eq!(own, FORMAT_VERSION, "{name}");
        for version in (0..=FORMAT_VERSION + 1).filter(|v| *v != own) {
            let relabelled = relabel(bytes, version);
            assert_eq!(
                VaultFile::parse(&relabelled).unwrap_err(),
                VaultError::UnsupportedVersion(version),
                "{name} relabelled {version}: file parser"
            );
            assert_refused(
                &relabelled,
                holder,
                VaultError::UnsupportedVersion(version),
                &format!("{name} relabelled {version}"),
            );
        }
        if *name != "empty" {
            assert_opens(bytes, holder, name);
        }
    }

    let upgraded = unlock(V5_FROM_V3_META).unwrap();
    for (name, bytes) in [("v3-basic", V3_BASIC), ("v3-meta", V3_META)] {
        assert_eq!(&bytes[4..6], &[0, 3], "{name}");
        assert_refused(
            bytes,
            &upgraded,
            VaultError::UnsupportedVersion(3),
            &format!("{name} as it is"),
        );
        let relabelled = relabel(bytes, FORMAT_VERSION);
        let locked = LockedVault::parse(&relabelled)
            .unwrap_or_else(|e| panic!("{name} as {FORMAT_VERSION}: {e}"));
        assert_eq!(locked.header().format_version, FORMAT_VERSION);
        if name == "v3-meta" {
            assert_eq!(locked.vault_id(), upgraded.header().vault_id, "{name}");
        }
        assert_refused(
            &relabelled,
            &upgraded,
            VaultError::WrongPassword,
            &format!("{name} relabelled {FORMAT_VERSION}"),
        );
    }
}

// ---------------------------------------------------------------------------------------
// Saves, upgrades and merges across versions
// ---------------------------------------------------------------------------------------

/// The literal stamps of the M-06 script on a vault made at 5 (2026-12-22, removal of
/// formats 1 to 4, package 4b), so that they stay pinned when the rows below 5 of the test
/// above go.
#[test]
fn the_restamp_rule_of_the_m06_script_at_5() {
    let c = m06(new_vault());
    let (a, b) = (unlock(&c.ours).unwrap(), unlock(&c.theirs).unwrap());
    assert_eq!(a.header().format_version, 5);
    let (ia, ib) = (a.get(c.id).unwrap(), b.get(c.id).unwrap());
    let fields = |i: &Item| -> Vec<u64> { i.fields.iter().map(|f| f.modified_at).collect() };
    assert_eq!(
        (ia.modified_at, ia.favorite, fields(ia)),
        (10_001, true, vec![8_000, 9_000])
    );
    assert_eq!(
        (ib.modified_at, ib.favorite, fields(ib)),
        (10_001, true, vec![8_000, 1])
    );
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
    {
        let (version, mut v) = (FORMAT_VERSION, new_vault());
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
        let changes: [(&str, Change); 3] = [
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
            assert_refused(&stale_header, &v, manifest(), &ctx);
            assert_refused(&stale_body, &later, manifest(), &ctx);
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
// Every bit of a file at 5 (which binds what version 4 binds)
// ---------------------------------------------------------------------------------------

/// Flip each bit of a small file at 5 in turn and open the result with the vault key
/// (the path that unwraps no slot, so nothing but the manifest and the records stands
/// between a flip and an open vault). No flip opens: every one is a parse error or an
/// authentication failure. A flip in the prefix is named by what it broke: the magic
/// (`BadMagic`), the version (`UnsupportedVersion` with the label the flip left, the older
/// formats 4 and 1 included since 2026-12-23) or the header length (`Truncated` when it
/// grew past the file, otherwise the header no longer decodes). Run on a file without
/// unknown keys (three-element entries) and on one with them at every site and an opaque
/// slot (four-element entry). (Named `..._of_a_v4_file_...` and run on `v4-basic` and
/// `v4-meta` until 2026-12-22.)
#[cfg(feature = "sync")]
#[test]
fn no_single_bit_flip_of_a_v5_file_opens_with_the_vault_key() {
    for (name, bytes) in [("v5-from-v4-basic", V5_FROM_V4_BASIC), ("v5-meta", V5_META)] {
        let key = unlock(bytes).unwrap().export_vault_key();
        let open = |b: &[u8]| LockedVault::parse(b)?.unlock_with_key(&key, device());
        assert!(open(bytes).is_ok(), "{name}");
        let mut kinds = std::collections::BTreeMap::<&str, usize>::new();
        let mut labels = std::collections::BTreeSet::<u16>::new();
        let mut flipped = bytes.to_vec();
        for bit in 0..bytes.len() * 8 {
            flipped[bit / 8] ^= 1 << (bit % 8);
            let kind = match open(&flipped) {
                Ok(_) => panic!("{name}: flipping bit {bit} (byte {}) opens", bit / 8),
                Err(VaultError::Tampered(TamperKind::Manifest)) => "manifest",
                Err(VaultError::Tampered(_)) => "item",
                Err(VaultError::WrongPassword) => "wrong key",
                Err(VaultError::Malformed(_)) => "malformed",
                // A flip in the version bytes: the label is refused as it reads, before
                // anything else. Only these 16 bits can give this verdict.
                Err(VaultError::UnsupportedVersion(label)) => {
                    assert_eq!((bit / 8) / 2, 2, "{name}: bit {bit} is outside the version");
                    assert_eq!(label, u16::from_be_bytes([flipped[4], flipped[5]]));
                    labels.insert(label);
                    "prefix"
                }
                Err(VaultError::BadMagic) => {
                    assert!(bit / 8 < 4, "{name}: bit {bit} is outside the magic");
                    "prefix"
                }
                Err(VaultError::Truncated) => {
                    assert!((6..10).contains(&(bit / 8)), "{name}: bit {bit}");
                    "prefix"
                }
                Err(other) => panic!("{name}: bit {bit}: {other:?}"),
            };
            *kinds.entry(kind).or_default() += 1;
            flipped[bit / 8] ^= 1 << (bit % 8);
        }
        assert_eq!(flipped, bytes);
        // Every flip of the version is refused by its label: the 16 labels one bit away
        // from 5. Two of them are older formats, 4 and 1, which parsed until 2026-12-23
        // (`MIN_FORMAT_VERSION` is 5 since) and were then refused by the AADs instead.
        let one_bit_from_5: std::collections::BTreeSet<u16> =
            (0..16).map(|b| FORMAT_VERSION ^ (1 << b)).collect();
        assert_eq!(labels, one_bit_from_5, "{name}");
        assert!(labels.contains(&4) && labels.contains(&1), "{name}");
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
