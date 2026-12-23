//! Format version 3 (security review 2026-11-26 I-04, 01 §4): every plaintext byte of the
//! file is authenticated. The manifest AAD's `header_digest` covers the whole header map
//! (`created_at` and unknown header keys included) plus the manifest record's own unknown
//! keys, and each manifest entry carries a digest of its item record's unknown plaintext
//! keys. A by-hand edit anywhere in the plaintext is therefore `Tampered(Manifest)` (header,
//! manifest record) or `Tampered(Item(id))` (item record). Version 1 and 2 files keep the
//! v1.1 binding until `upgrade_format` moves them up.
//!
//! Since 2026-11-30 new vaults are version 4, which binds everything version 3 binds the
//! same way (and each record's bytes on top, `tests/v4_binding.rs`), and since 2026-12-19
//! version 5, which binds the same plaintext. The tamper map of version 3 is the one format
//! 5 inherits, so the tests of it run on a fresh file at 5 **and** on committed files at 5
//! (2026-12-22, removal of formats 1 to 4, package 4a; until then the committed version 3
//! fixtures): `v5-from-v3-meta` (unknown keys at every plaintext site, `v3-meta` upgraded),
//! `v5-from-v4-basic` (two items, none) and a file at 5 saved by this build
//! ([`saved_v5_bytes`]). The tests of files below 5 as such (a version 1 or 2 file read and
//! saved, the upgrade, a merge from below 3) still use those fixtures.

mod common;

use ciborium::Value;
use common::*;
use vault_core::format::{PLAINTEXT_BINDING_VERSION, VaultFile};
use vault_core::{
    ExposeSecret, FORMAT_VERSION, KdfParams, LockedVault, TamperKind, UnlockedVault, Uuid,
    VaultError,
};

/// `v3-meta` upgraded to 5 (`tests/fixtures_v5.rs`): one item, and one unknown key at each
/// plaintext site (header, kdf map, slot, item record, manifest record), all bound.
const V5_FROM_V3_META: &[u8] = include_bytes!("fixtures/v5-from-v3-meta.vault");
/// `v4-basic` upgraded to 5: two items, no unknown plaintext key.
const V5_FROM_V4_BASIC: &[u8] = include_bytes!("fixtures/v5-from-v4-basic.vault");

fn t(s: &str) -> Value {
    Value::Text(s.to_owned())
}

fn manifest() -> VaultError {
    VaultError::Tampered(TamperKind::Manifest)
}

fn item(id: Uuid) -> VaultError {
    VaultError::Tampered(TamperKind::Item(id))
}

/// A fresh vault (the current version, which binds all that version 3 binds) with three
/// items, saved.
fn fresh_bytes() -> Vec<u8> {
    let mut v = new_vault();
    populate(&mut v, 3);
    let bytes = v.serialize();
    assert_eq!(&bytes[4..6], &FORMAT_VERSION.to_be_bytes());
    bytes
}

/// A file at 5 saved by this build from a committed one: `v5-from-v4-basic` opened as
/// `device()` with three more items.
fn saved_v5_bytes() -> Vec<u8> {
    let mut v = unlock(V5_FROM_V4_BASIC).unwrap();
    v.set_device_id(device());
    populate(&mut v, 3);
    let bytes = v.serialize();
    assert_eq!(&bytes[4..6], &[0, 5]);
    bytes
}

#[test]
fn version_constants() {
    assert_eq!(FORMAT_VERSION, 5);
    assert_eq!(PLAINTEXT_BINDING_VERSION, 3);
    assert_eq!(new_vault().header().format_version, FORMAT_VERSION);
}

#[test]
fn tampered_header_created_at_is_tampered_manifest() {
    for (name, bytes) in [
        ("fresh", fresh_bytes()),
        ("saved at 5", saved_v5_bytes()),
        ("v5-from-v4-basic", V5_FROM_V4_BASIC.to_vec()),
        ("v5-from-v3-meta", V5_FROM_V3_META.to_vec()),
    ] {
        let original = VaultFile::parse(&bytes).unwrap().header.created_at;
        for edit in [original + 1, original.saturating_sub(1), 0, u64::MAX] {
            if edit == original {
                continue;
            }
            let tampered = rewrite(&bytes, |f| f.header.created_at = edit);
            assert_eq!(
                VaultFile::parse(&tampered).unwrap().header.created_at,
                edit,
                "{name}: the edit is in the plaintext"
            );
            assert_eq!(unlock(&tampered).unwrap_err(), manifest(), "{name}: {edit}");
        }
    }
}

#[test]
fn injected_altered_or_removed_unknown_header_key_is_tampered_manifest() {
    for (name, bytes) in [
        ("fresh", fresh_bytes()),
        ("saved at 5", saved_v5_bytes()),
        ("v5-from-v4-basic", V5_FROM_V4_BASIC.to_vec()),
        ("v5-from-v3-meta", V5_FROM_V3_META.to_vec()),
    ] {
        let injected = rewrite(&bytes, |f| {
            f.header.extras.push((t("x_injected"), t("evil")))
        });
        assert_eq!(unlock(&injected).unwrap_err(), manifest(), "{name}: inject");
        // Unknown keys inside `kdf` and on the known slot are bound too (they were under
        // v1.1 already; still true).
        let kdf = rewrite(&bytes, |f| {
            f.header.kdf_extras.push((t("x_kdf2"), Value::Null))
        });
        assert_eq!(unlock(&kdf).unwrap_err(), manifest(), "{name}: kdf");
        let slot = rewrite(&bytes, |f| {
            f.header.slots[0]
                .as_key_mut()
                .unwrap()
                .extras
                .push((t("x_slot2"), Value::Null));
        });
        assert_eq!(unlock(&slot).unwrap_err(), manifest(), "{name}: slot");
    }
    // `v5-from-v3-meta` carries an unknown header key: altering or removing it is caught as
    // well.
    let file = VaultFile::parse(V5_FROM_V3_META).unwrap();
    assert_eq!(file.header.extras.len(), 1);
    let altered = rewrite(V5_FROM_V3_META, |f| f.header.extras[0].1 = t("changed"));
    assert_eq!(unlock(&altered).unwrap_err(), manifest(), "alter");
    let removed = rewrite(V5_FROM_V3_META, |f| f.header.extras.clear());
    assert_eq!(unlock(&removed).unwrap_err(), manifest(), "remove");
    // The unknown key is kept through a save by this build (01 §9).
    let reopened = unlock(V5_FROM_V3_META).unwrap();
    let saved = VaultFile::parse(&reopened.serialize()).unwrap();
    assert_eq!(saved.header.extras, file.header.extras);
}

/// (Named `..._in_a_v3_file_...` until 2026-12-22: the version 3 binding, inherited by 5.)
#[test]
fn stripping_or_moving_the_header_stamp_in_a_v5_file_is_tampered_manifest() {
    for (name, bytes) in [("fresh", fresh_bytes()), ("saved at 5", saved_v5_bytes())] {
        let stripped = rewrite(&bytes, |f| {
            f.header.slots_modified_at = None;
            f.header.slots_device_id = None;
        });
        assert!(
            VaultFile::parse(&stripped)
                .unwrap()
                .header
                .digest()
                .is_some(),
            "from version 3 a file is digest-bound even without a stamp, so the strip cannot evade the check"
        );
        assert_eq!(unlock(&stripped).unwrap_err(), manifest(), "{name}");
        let raised = rewrite(&bytes, |f| {
            f.header.slots_modified_at = Some(f.header.slots_modified_at.unwrap() + 1);
        });
        assert_eq!(unlock(&raised).unwrap_err(), manifest(), "{name}");
        let other_device = rewrite(&bytes, |f| f.header.slots_device_id = Some(Uuid::nil()));
        assert_eq!(unlock(&other_device).unwrap_err(), manifest(), "{name}");
    }
}

#[test]
fn injected_unknown_item_record_key_is_tampered_item_naming_that_record() {
    for (name, bytes) in [
        ("fresh", fresh_bytes()),
        ("saved at 5", saved_v5_bytes()),
        ("v5-from-v4-basic", V5_FROM_V4_BASIC.to_vec()),
    ] {
        let file = VaultFile::parse(&bytes).unwrap();
        assert!(file.items.len() >= 2);
        assert!(file.items.iter().all(|r| r.extras.is_empty()));
        for idx in 0..file.items.len() {
            let id = file.items[idx].id;
            let injected = rewrite(&bytes, |f| {
                f.items[idx]
                    .extras
                    .push((t("x_record_injected"), Value::Bytes(vec![0xEE])));
            });
            // The record's own tag still verifies (extras are outside the item AAD); the
            // manifest's digest is what names the record.
            assert_eq!(
                unlock(&injected).unwrap_err(),
                item(id),
                "{name}: item {idx}"
            );
        }
        // Two records tampered: the first in id order is reported (records are id-sorted
        // on disk, so that is the first record).
        let both = rewrite(&bytes, |f| {
            for r in f.items.iter_mut() {
                r.extras.push((t("x"), Value::Null));
            }
        });
        assert_eq!(
            unlock(&both).unwrap_err(),
            item(file.items[0].id),
            "{name}: both"
        );
    }
}

#[test]
fn altered_or_removed_unknown_item_record_key_is_tampered_item() {
    let file = VaultFile::parse(V5_FROM_V3_META).unwrap();
    assert_eq!(file.items.len(), 1);
    let id = file.items[0].id;
    assert_eq!(
        file.items[0].extras.len(),
        1,
        "v5-from-v3-meta carries a record extra"
    );
    assert!(
        unlock(V5_FROM_V3_META).is_ok(),
        "the committed bytes verify"
    );

    let meta = V5_FROM_V3_META;
    let altered_value = rewrite(meta, |f| f.items[0].extras[0].1 = Value::Bytes(vec![0]));
    assert_eq!(unlock(&altered_value).unwrap_err(), item(id), "value");
    let renamed_key = rewrite(meta, |f| f.items[0].extras[0].0 = t("x_renamed"));
    assert_eq!(unlock(&renamed_key).unwrap_err(), item(id), "key");
    let removed = rewrite(meta, |f| f.items[0].extras.clear());
    assert_eq!(unlock(&removed).unwrap_err(), item(id), "removed");
    let added = rewrite(meta, |f| {
        f.items[0].extras.push((t("x_second"), Value::Null))
    });
    assert_eq!(unlock(&added).unwrap_err(), item(id), "second key");

    // A dropped record is still Manifest (the pair check runs first), and a flipped
    // ciphertext byte is still the record's own tag failure (02 guarantee 4).
    for (name, bytes) in [("fresh", fresh_bytes()), ("saved at 5", saved_v5_bytes())] {
        let file = VaultFile::parse(&bytes).unwrap();
        let dropped = rewrite(&bytes, |f| {
            f.items.remove(1);
        });
        assert_eq!(unlock(&dropped).unwrap_err(), manifest(), "{name}");
        let flipped = rewrite(&bytes, |f| {
            f.items[1].ct[0] ^= 1;
            f.items[1].extras.push((t("x"), Value::Null));
        });
        assert_eq!(
            unlock(&flipped).unwrap_err(),
            item(file.items[1].id),
            "{name}"
        );
    }
}

#[test]
fn injected_altered_or_removed_unknown_manifest_record_key_is_tampered_manifest() {
    for (name, bytes) in [
        ("fresh", fresh_bytes()),
        ("saved at 5", saved_v5_bytes()),
        ("v5-from-v4-basic", V5_FROM_V4_BASIC.to_vec()),
    ] {
        let injected = rewrite(&bytes, |f| {
            f.manifest.extras.push((t("x_man"), Value::Null))
        });
        assert_eq!(unlock(&injected).unwrap_err(), manifest(), "{name}");
    }
    let file = VaultFile::parse(V5_FROM_V3_META).unwrap();
    assert_eq!(
        file.manifest.extras.len(),
        1,
        "v5-from-v3-meta carries a manifest extra"
    );
    let altered = rewrite(V5_FROM_V3_META, |f| {
        f.manifest.extras[0].1 = Value::Bool(true)
    });
    assert_eq!(unlock(&altered).unwrap_err(), manifest(), "alter");
    let removed = rewrite(V5_FROM_V3_META, |f| f.manifest.extras.clear());
    assert_eq!(unlock(&removed).unwrap_err(), manifest(), "remove");
}

/// The same edits on the `unlock_with_key` path (vault-sync's watcher): identical verdicts
/// on a vault with items; an empty vault keeps the documented `WrongPassword` residual.
#[cfg(feature = "sync")]
#[test]
fn key_path_reports_the_same_tamper_kinds() {
    let mut fresh = new_vault();
    populate(&mut fresh, 2);
    let mut committed = unlock(V5_FROM_V4_BASIC).unwrap();
    committed.set_device_id(device());
    for (name, v) in [("fresh", fresh), ("v5-from-v4-basic", committed)] {
        let key = v.export_vault_key();
        let bytes = v.serialize();
        let own = v.header().format_version;
        let open = |b: &[u8]| LockedVault::parse(b)?.unlock_with_key(&key, device());
        assert!(open(&bytes).is_ok(), "{name}");
        let id = VaultFile::parse(&bytes).unwrap().items[1].id;
        let created = rewrite(&bytes, |f| f.header.created_at += 1);
        assert_eq!(open(&created).unwrap_err(), manifest(), "{name}");
        let header_key = rewrite(&bytes, |f| f.header.extras.push((t("x"), Value::Null)));
        assert_eq!(open(&header_key).unwrap_err(), manifest(), "{name}");
        let record_key = rewrite(&bytes, |f| f.items[1].extras.push((t("x"), Value::Null)));
        assert_eq!(open(&record_key).unwrap_err(), item(id), "{name}");
        let manifest_key = rewrite(&bytes, |f| f.manifest.extras.push((t("x"), Value::Null)));
        assert_eq!(open(&manifest_key).unwrap_err(), manifest(), "{name}");
        // Prefix relabel on the key path. Since 2026-12-23 no label but 5 is read
        // (`MIN_FORMAT_VERSION`), so the relabelled file never reaches the key: it is
        // refused at parse with its label, 0 and the label above included. Until then a
        // label of 1 to 4 parsed and was `WrongPassword` here (every AAD binds the
        // version, so nothing authenticated under the key: the 2026-11-21 L1 rule); what
        // the row guards is unchanged, a relabelled file opens nothing with the key.
        assert_eq!(own, FORMAT_VERSION, "{name}");
        for version in (0..=FORMAT_VERSION + 1).filter(|v| *v != own) {
            let relabelled = with_prefix_version(&bytes, version);
            assert_eq!(
                open(&relabelled).unwrap_err(),
                VaultError::UnsupportedVersion(version),
                "{name}: key path, relabelled {version}"
            );
        }
    }

    let empty = new_vault();
    let key = empty.export_vault_key();
    let bytes = empty.serialize();
    let created = rewrite(&bytes, |f| f.header.created_at += 1);
    assert_eq!(
        LockedVault::parse(&created)
            .unwrap()
            .unlock_with_key(&key, device())
            .unwrap_err(),
        VaultError::WrongPassword,
        "empty vault: the manifest is the only tag check (documented residual)"
    );
    assert_eq!(
        unlock(&created).unwrap_err(),
        manifest(),
        "password path names it"
    );
}

/// `bytes` with its prefix relabelled as `version` (the only way to move a file between
/// versions by hand), nothing else touched.
fn with_prefix_version(bytes: &[u8], version: u16) -> Vec<u8> {
    let mut b = bytes.to_vec();
    b[4..6].copy_from_slice(&version.to_be_bytes());
    b
}

/// A file at 5 relabelled as an older version opens nothing. Since 2026-12-23 that is
/// decided at parse: versions 1 to 4 are no longer read (`MIN_FORMAT_VERSION` is 5), so
/// the relabelled file is `UnsupportedVersion` with its label on both parsers and no
/// unlock path is ever reached. Until then such a file parsed and nothing opened, because
/// the slot AAD binds the version: the password path was `WrongPassword` (01 §7: a slot
/// tag failure on a cleanly parsed header is never `Tampered`), and so was
/// `unlock_with_kek`. The property is the same, the refusal comes earlier.
///
/// (Named `prefix_downgrade_of_a_v3_file_opens_nothing` until 2026-12-22, when its committed
/// files moved from `v3-basic` and `v3-meta` to their successors at 5.)
#[test]
fn prefix_downgrade_of_a_v5_file_opens_nothing() {
    for (name, bytes) in [
        ("fresh", fresh_bytes()),
        ("saved at 5", saved_v5_bytes()),
        ("v5-from-v4-basic", V5_FROM_V4_BASIC.to_vec()),
        ("v5-from-v3-meta", V5_FROM_V3_META.to_vec()),
        ("empty", new_vault().serialize()),
    ] {
        let own = u16::from_be_bytes([bytes[4], bytes[5]]);
        assert_eq!(own, FORMAT_VERSION, "{name}");
        for version in (0..own).rev() {
            let downgraded = with_prefix_version(&bytes, version);
            let refused = VaultError::UnsupportedVersion(version);
            assert_eq!(
                VaultFile::parse(&downgraded).unwrap_err(),
                refused,
                "{name} relabelled {version}: file parser"
            );
            assert_eq!(
                LockedVault::parse(&downgraded).unwrap_err(),
                refused,
                "{name} relabelled {version}: locked vault"
            );
            assert_eq!(
                unlock(&downgraded).unwrap_err(),
                refused,
                "{name} relabelled {version}: password path"
            );
        }
        // The genuine prefix still opens.
        assert!(unlock(&bytes).is_ok(), "{name}");
    }
    // A relabel above what this build reads is refused the same way.
    let next = FORMAT_VERSION + 1;
    assert_eq!(
        LockedVault::parse(&with_prefix_version(V5_FROM_V4_BASIC, next)).unwrap_err(),
        VaultError::UnsupportedVersion(next)
    );
}

/// How many unknown keys a file carries at the four plaintext sites outside the item
/// records: `[header, kdf map, first key slot, manifest record]`.
fn unknown_key_sites(file: &VaultFile) -> [usize; 4] {
    let slot = file.header.slots.iter().find_map(|s| s.as_key()).unwrap();
    [
        file.header.extras.len(),
        file.header.kdf_extras.len(),
        slot.extras.len(),
        file.manifest.extras.len(),
    ]
}

fn assert_opens_on_both_paths(bytes: &[u8], v: &UnlockedVault) {
    assert_vaults_eq(&unlock(bytes).unwrap(), v);
    #[cfg(feature = "sync")]
    LockedVault::parse(bytes)
        .unwrap()
        .unlock_with_key(&v.export_vault_key(), device())
        .unwrap();
}

/// The self-merge half of the test above, at 5 (2026-12-22, removal of formats 1 to 4,
/// package 4b): a vault at 5 keeps every unknown key (header, kdf map, slot, item record,
/// manifest record; all bound) through a merge with its own copy and a save. The file is
/// `v5-from-v3-meta`, which carries one at each site.
#[test]
fn a_v5_vault_keeps_every_unknown_key_through_a_self_merge_and_a_save() {
    let before = VaultFile::parse(V5_FROM_V3_META).unwrap();
    assert_eq!(before.header.format_version, FORMAT_VERSION);
    assert_eq!(unknown_key_sites(&before), [1, 1, 1, 1]);
    assert_eq!(before.items[0].extras.len(), 1);
    let mut v = unlock(V5_FROM_V3_META).unwrap();
    v.set_device_id(device());
    assert!(
        !v.merge_from(&unlock(V5_FROM_V3_META).unwrap())
            .unwrap()
            .changed()
    );
    let saved = v.serialize();
    let unchanged = VaultFile::parse(&saved).unwrap();
    assert_eq!(unchanged.header, before.header, "a self-merge and a save");
    assert_eq!(
        unknown_key_sites(&unchanged),
        [1, 1, 1, 1],
        "nothing dropped"
    );
    assert_eq!(unchanged.manifest.extras, before.manifest.extras);
    assert_eq!(unchanged.items[0].extras, before.items[0].extras);
    assert_opens_on_both_paths(&saved, &v);
}

/// Header merge: unknown header keys travel with the winning header (whole header = one
/// unit under version 3); the loser's are replaced, ours are kept when ours wins. The
/// merged file verifies because the writer recomputes every digest.
#[test]
fn header_extras_travel_with_the_winning_header_and_the_merged_file_verifies() {
    let mut a = new_vault();
    populate(&mut a, 1);
    a.header_extras_mut().push((t("x_from_a"), t("a")));
    let mut b = unlock(&a.serialize()).unwrap();
    b.set_device_id(Uuid::from_u128(0xB));
    assert_eq!(b.header().extras, vec![(t("x_from_a"), t("a"))]);

    // B makes a slot change with a newer stamp and a different unknown key.
    let newer = a.header().slots_stamp() + 100;
    b.change_password(&pw(), &pw(), KdfParams::for_tests(), newer)
        .unwrap();
    b.header_extras_mut().clear();
    b.header_extras_mut().push((t("x_from_b"), t("b")));
    let b_snap = unlock(&b.serialize()).unwrap();
    assert_eq!(b_snap.header().extras, vec![(t("x_from_b"), t("b"))]);

    let report = a.merge_from(&b_snap).unwrap();
    assert!(report.header_updated);
    assert_eq!(
        a.header().extras,
        vec![(t("x_from_b"), t("b"))],
        "theirs won: theirs' keys"
    );
    assert_eq!(a.header().slots_modified_at, Some(newer));
    assert_eq!(a.header().created_at, b_snap.header().created_at);
    let merged = a.serialize();
    let re = unlock(&merged).unwrap();
    assert_eq!(re.header(), a.header());

    // The other way round: B merging the (now identical-header) A keeps its own.
    let a_snap = unlock(&merged).unwrap();
    assert!(!b.merge_from(&a_snap).unwrap().header_updated);
    assert_eq!(b.header().extras, vec![(t("x_from_b"), t("b"))]);

    // Ours wins (older peer): our keys stay.
    let mut c: UnlockedVault = unlock(&merged).unwrap();
    c.set_device_id(device());
    c.header_extras_mut().push((t("x_from_c"), t("c")));
    let older = unlock(&a.serialize()).unwrap();
    assert!(!c.merge_from(&older).unwrap().header_updated);
    assert_eq!(
        c.header().extras,
        vec![(t("x_from_b"), t("b")), (t("x_from_c"), t("c"))]
    );
    assert!(unlock(&c.serialize()).is_ok());
}

/// A record-level unknown key read from a file at 5 survives every kind of save (the
/// digest is recomputed from memory) and is dropped with the record it belonged to.
/// (Named `..._under_v3` until 2026-12-22, when it read `v3-meta`.)
#[test]
fn record_extras_survive_saves_and_mutations_under_v5() {
    let mut v = unlock(V5_FROM_V3_META).unwrap();
    v.set_device_id(device());
    let id = v.items().next().unwrap().id;
    v.set_field_named(id, "username", secret("edited"), T_EDIT)
        .unwrap();
    let saved = v.serialize();
    let file = VaultFile::parse(&saved).unwrap();
    assert_eq!(
        file.items[0].extras.len(),
        1,
        "record extra kept across an edit"
    );
    let re = unlock(&saved).unwrap();
    assert_eq!(
        re.get(id)
            .unwrap()
            .field("username")
            .unwrap()
            .value
            .expose_secret(),
        "edited"
    );
    // `delete_permanently` strips the record's unknown keys with its content; the file
    // still verifies (absent digest == no keys).
    let mut re = re;
    re.set_device_id(device());
    re.delete(id, T_EDIT + 1).unwrap();
    re.delete_permanently(id, T_EDIT + 2).unwrap();
    let stripped = re.serialize();
    assert!(
        VaultFile::parse(&stripped).unwrap().items[0]
            .extras
            .is_empty()
    );
    assert!(unlock(&stripped).is_ok());
}

const T_EDIT: u64 = 1_800_000_000_000;
