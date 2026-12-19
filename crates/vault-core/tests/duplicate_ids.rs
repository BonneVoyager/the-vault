//! A file whose body holds two records with one item id, and a manifest that lists an id
//! twice (hardening review 2026-12-04). The unlock compares the records' `(id,
//! modified_at)` pairs, sorted, with the manifest's entries one by one, and collects the
//! items into a map keyed by id; nothing else says "an id appears once". These tests pin
//! what that gives for every format version, so that a change to the comparison (a set
//! instead of a list, a map built before the count is taken) cannot quietly lose it.
//!
//! What a writer WITHOUT the vault key can build is refused in every version, 1 to 4:
//!
//! - a copy of a genuine record added anywhere: `Tampered(Manifest)` (the record count is
//!   in the manifest AAD);
//! - a genuine record replaced by a copy of another: `Tampered(Manifest)` (the pairs no
//!   longer match the entries);
//! - the same with the copy's plaintext `id` (and `modified_at`) relabelled to the replaced
//!   record's: `Tampered(Item(that id))` (both are in the record's AAD);
//! - two different genuine records of one item (an earlier save, an earlier version):
//!   `Tampered(Manifest)`.
//!
//! A manifest listing an id twice can only be sealed by a holder of the vault key. Over an
//! honest body it is `Tampered(Manifest)`. Over a body that carries one record per entry
//! every tag, pair and hash agrees, and the unlock refuses it by the rule added on
//! 2026-12-05: the ids of the authenticated manifest must be strictly increasing, else
//! `Malformed("manifest: ids not strictly increasing")`, in every version. Until then such
//! a file opened and showed whichever record of the id came last in the file, an order
//! nothing binds, so two records swapped without the key rolled the item back.

mod common;

use common::*;
use vault_core::format::{ItemRecord, VaultFile};
use vault_core::{TamperKind, Uuid, VaultError};

fn manifest() -> VaultError {
    VaultError::Tampered(TamperKind::Manifest)
}

fn item(id: Uuid) -> VaultError {
    VaultError::Tampered(TamperKind::Item(id))
}

/// One file per format version, each with at least two item records; the version 1 file
/// is never stamped (no header digest at all), the version 2 file is stamped.
fn files() -> Vec<(&'static str, Vec<u8>)> {
    let (mut fresh, mut four) = (new_vault(), v4_vault());
    populate(&mut fresh, 3);
    populate(&mut four, 3);
    let files = vec![
        (
            "v1-basic",
            include_bytes!("fixtures/v1-basic.vault").to_vec(),
        ),
        (
            "v2-basic",
            include_bytes!("fixtures/v2-basic.vault").to_vec(),
        ),
        (
            "v3-basic",
            include_bytes!("fixtures/v3-basic.vault").to_vec(),
        ),
        (
            "v4-basic",
            include_bytes!("fixtures/v4-basic.vault").to_vec(),
        ),
        ("v4 new", four.serialize()),
        ("v5 new", fresh.serialize()),
        (
            "v5-history",
            include_bytes!("fixtures/v5-history.vault").to_vec(),
        ),
    ];
    for (i, (name, bytes)) in files.iter().enumerate() {
        let file = VaultFile::parse(bytes).unwrap();
        assert_eq!(
            file.header.format_version,
            [1, 2, 3, 4, 4, vault_core::FORMAT_VERSION, 5][i],
            "{name}"
        );
        assert!(
            file.items.len() >= 2,
            "{name}: {} records",
            file.items.len()
        );
    }
    files
}

fn records(bytes: &[u8]) -> Vec<ItemRecord> {
    VaultFile::parse(bytes).unwrap().items
}

/// `bytes` is refused with `expected` by the password and, with feature `sync`, by the
/// vault key of `good` (the same file before the edit): the key path shares the check.
fn assert_refused(bytes: &[u8], good: &[u8], expected: &VaultError, what: &str) {
    assert_eq!(&unlock(bytes).unwrap_err(), expected, "{what}: password");
    #[cfg(feature = "sync")]
    {
        let handle = unlock(good).unwrap().export_vault_key();
        let locked = vault_core::LockedVault::parse(bytes).unwrap();
        let err = locked.unlock_with_key(&handle, device()).unwrap_err();
        assert_eq!(&err, expected, "{what}: vault key");
    }
    #[cfg(not(feature = "sync"))]
    let _ = good;
}

/// A copy of a genuine record added to the body, at the end, at the front or right after
/// the original: two records with one id, both authentic. `Tampered(Manifest)` in every
/// version, for every record.
#[test]
fn a_copied_record_added_to_the_body_is_tampered_manifest_in_every_version() {
    for (name, bytes) in files() {
        let n = records(&bytes).len();
        for i in 0..n {
            for (place, at) in [("end", n), ("front", 0), ("adjacent", i + 1)] {
                let doubled = rewrite(&bytes, |f| {
                    let copy = f.items[i].clone();
                    f.items.insert(at, copy);
                });
                assert_eq!(records(&doubled).len(), n + 1);
                let what = format!("{name}: record {i} copied to the {place}");
                assert_refused(&doubled, &bytes, &manifest(), &what);
            }
        }
        // Every record twice, and one record three times.
        let all = rewrite(&bytes, |f| f.items.extend(f.items.clone()));
        assert_refused(&all, &bytes, &manifest(), &format!("{name}: all twice"));
        let thrice = rewrite(&bytes, |f| {
            let copy = f.items[0].clone();
            f.items.extend([copy.clone(), copy]);
        });
        assert_refused(&thrice, &bytes, &manifest(), &format!("{name}: thrice"));
    }
}

/// A genuine record replaced by a copy of another one: the record count is unchanged, one
/// id appears twice and one is gone. `Tampered(Manifest)` in every version, for every
/// ordered pair of records.
#[test]
fn a_record_replaced_by_a_copy_of_another_is_tampered_manifest_in_every_version() {
    for (name, bytes) in files() {
        let n = records(&bytes).len();
        for from in 0..n {
            for to in (0..n).filter(|to| *to != from) {
                let replaced = rewrite(&bytes, |f| f.items[to] = f.items[from].clone());
                let ids: Vec<Uuid> = records(&replaced).iter().map(|r| r.id).collect();
                assert_eq!(ids.len(), n);
                assert_eq!(ids.iter().filter(|id| **id == ids[from]).count(), 2);
                let what = format!("{name}: record {to} replaced by a copy of {from}");
                assert_refused(&replaced, &bytes, &manifest(), &what);
            }
        }
    }
}

/// The same replacement with the copy's plaintext `id` relabelled to the replaced
/// record's, so that every id appears once again; and with `modified_at` relabelled too,
/// so that the `(id, modified_at)` pairs are exactly the manifest's. The id and the stamp
/// are in the record's AAD (01 §4), so the relabelled record fails its own tag:
/// `Tampered(Item(id))` with the id it claims, in every version. A copy appended under a
/// fresh id fails the same way.
#[test]
fn a_copied_record_relabelled_to_another_id_is_tampered_item_in_every_version() {
    for (name, bytes) in files() {
        let original = records(&bytes);
        let n = original.len();
        for from in 0..n {
            for to in (0..n).filter(|to| *to != from) {
                let victim = original[to].id;
                for with_stamp in [false, true] {
                    let relabelled = rewrite(&bytes, |f| {
                        let mut copy = f.items[from].clone();
                        copy.id = victim;
                        if with_stamp {
                            copy.modified_at = f.items[to].modified_at;
                        }
                        f.items[to] = copy;
                    });
                    let pairs = |b: &[u8]| -> Vec<(Uuid, u64)> {
                        records(b).iter().map(|r| (r.id, r.modified_at)).collect()
                    };
                    if with_stamp {
                        assert_eq!(pairs(&relabelled), pairs(&bytes), "the manifest's pairs");
                    }
                    let what = format!("{name}: {from} over {to}, stamp {with_stamp}");
                    assert_refused(&relabelled, &bytes, &item(victim), &what);
                }
            }
            let fresh = Uuid::from_u128(0xD0_0B1E + from as u128);
            let appended = rewrite(&bytes, |f| {
                let mut copy = f.items[from].clone();
                copy.id = fresh;
                f.items.push(copy);
            });
            let what = format!("{name}: {from} appended under a fresh id");
            assert_refused(&appended, &bytes, &item(fresh), &what);
        }
    }
}

/// Two DIFFERENT genuine records of one item in one body: the current one beside the
/// record of an earlier save of the same state (same pair, other bytes) or of an earlier
/// version (other stamp), added or put in place of another item's record, in either file
/// order. `Tampered(Manifest)` in every version.
#[test]
fn two_genuine_records_of_one_item_are_tampered_manifest_in_every_version() {
    for (name, bytes) in files() {
        let mut v = unlock(&bytes).unwrap();
        v.set_device_id(device());
        let id = records(&bytes)[0].id;
        let same_state = v.serialize();
        v.update(id, 1_900_000_000_000, |i| i.title.push_str(" (edited)"))
            .unwrap();
        let current = v.serialize();
        let position = |b: &[u8]| records(b).iter().position(|r| r.id == id).unwrap();
        let at = position(&current);
        let other = (at + 1) % records(&current).len();
        for (which, donor) in [("earlier save", &same_state), ("earlier version", &bytes)] {
            let old = records(donor)[position(donor)].clone();
            assert_ne!(old.ct, records(&current)[at].ct);
            for (place, edit) in [
                ("appended", 0),
                ("before the current one", 1),
                ("over another item's record", 2),
            ] {
                let two = rewrite(&current, |f| match edit {
                    0 => f.items.push(old.clone()),
                    1 => f.items.insert(at, old.clone()),
                    _ => f.items[other] = old.clone(),
                });
                let what = format!("{name}: {which}, {place}");
                assert_refused(&two, &current, &manifest(), &what);
            }
        }
    }
}

/// A manifest that lists an id twice, sealed by a key holder, over an honest body (every
/// id once): one entry more than there are records, or an entry in place of another
/// item's so that the counts agree. `Tampered(Manifest)` in every version.
#[test]
fn a_manifest_listing_an_id_twice_over_an_honest_body_is_tampered_manifest() {
    for (name, bytes) in files() {
        let extra = reseal_entries(&bytes, |entries| {
            let copy = entries[0];
            entries.insert(1, copy);
        });
        assert_refused(
            &extra,
            &bytes,
            &manifest(),
            &format!("{name}: one entry more"),
        );
        let in_place = reseal_entries(&bytes, |entries| entries[1] = entries[0]);
        assert_refused(&in_place, &bytes, &manifest(), &format!("{name}: in place"));
        // Listed twice with two stamps, the body holding only the record of one of them.
        let two_stamps = reseal_entries(&bytes, |entries| {
            let mut copy = entries[0];
            copy.modified_at += 1;
            entries.insert(1, copy);
        });
        assert_refused(
            &two_stamps,
            &bytes,
            &manifest(),
            &format!("{name}: two stamps"),
        );
    }
}

// ---------------------------------------------------------------------------------------
// A key holder's manifest that lists an id twice over a body that carries it twice
// ---------------------------------------------------------------------------------------

fn not_increasing() -> VaultError {
    VaultError::Malformed("manifest: ids not strictly increasing".into())
}

/// `body` with its manifest sealed again by a key holder (`key` is the vault's manifest
/// key): one entry per record, in id order and, for one id, in file order, so the manifest
/// lists an id as often as the body carries it.
fn sealed_over(key: &[u8; 32], body: &[u8]) -> Vec<u8> {
    reseal(key, body, |_| ())
}

/// The SAME record twice and a manifest that lists its entry twice (`[A, A, B, ..]`, the
/// record count in the AAD equal to the body's): both records authenticate, the sorted
/// pairs equal the entries one by one, and at version 4 both hashes match. Refused as
/// `Malformed` in every version, wherever the copy stands and for every record.
#[test]
fn a_manifest_listing_an_id_twice_over_a_body_carrying_it_twice_is_malformed() {
    for (name, bytes) in files() {
        let key = manifest_key(&bytes);
        let n = records(&bytes).len();
        for i in 0..n {
            for (place, at) in [("front", 0), ("end", n), ("adjacent", i)] {
                let body = rewrite(&bytes, |f| {
                    let copy = f.items[i].clone();
                    f.items.insert(at, copy);
                });
                let twice = sealed_over(&key, &body);
                assert_eq!(records(&twice).len(), n + 1);
                let what = format!("{name}: record {i} twice, copy at the {place}");
                assert_refused(&twice, &bytes, &not_increasing(), &what);
            }
        }
        // The same manifest over the honest body is the tag failure it always was, and
        // the honest file still opens.
        unlock(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

/// TWO VERSIONS of one item (the record from before an edit and the current one) and a
/// key holder's manifest listing both `(id, t_old)` and `(id, t_new)`. With the old record
/// first the entries equal the sorted pairs: this is the file that used to open, and that
/// a swap of the two records, made WITHOUT the key, turned into one showing the old
/// content (the last record of an id won, and nothing binds the record order). Both are
/// `Malformed` now. Sealed with the old record last, the entries come out in the other
/// order and the pair comparison refuses it as `Tampered(Manifest)`, as before, and so it
/// does after the keyless swap (the records are compared as a sorted set, so their order
/// changes no answer). No order opens.
#[test]
fn two_listed_versions_of_one_item_open_in_no_record_order() {
    for (name, bytes) in files() {
        let old = records(&bytes)[0].clone();
        let mut v = unlock(&bytes).unwrap();
        v.set_device_id(device());
        v.update(old.id, 1_900_000_000_000, |i| {
            i.title = "the newer title".into()
        })
        .unwrap();
        let current = v.serialize();
        let key = manifest_key(&current);
        let swap = |b: &[u8]| {
            let at = |f: &VaultFile, stamp: u64| {
                let found = f
                    .items
                    .iter()
                    .position(|r| r.id == old.id && r.modified_at == stamp);
                found.unwrap()
            };
            rewrite(b, |f| {
                let newer = f
                    .items
                    .iter()
                    .find(|r| r.id == old.id && r.modified_at != old.modified_at);
                let (a, b) = (at(f, old.modified_at), at(f, newer.unwrap().modified_at));
                f.items.swap(a, b);
            })
        };

        let old_first = sealed_over(&key, &rewrite(&current, |f| f.items.insert(0, old.clone())));
        assert_refused(
            &old_first,
            &current,
            &not_increasing(),
            &format!("{name}: old first"),
        );
        let swapped = swap(&old_first);
        assert_ne!(
            records(&swapped)[0].modified_at,
            old.modified_at,
            "the keyless swap"
        );
        assert_refused(
            &swapped,
            &current,
            &not_increasing(),
            &format!("{name}: swapped"),
        );

        let old_last = sealed_over(&key, &rewrite(&current, |f| f.items.push(old.clone())));
        assert_refused(
            &old_last,
            &current,
            &manifest(),
            &format!("{name}: old last"),
        );
        let what = format!("{name}: old last, swapped");
        assert_refused(&swap(&old_last), &current, &manifest(), &what);
    }
}

/// Two records of one `(id, modified_at)` with different bytes (two saves of one state)
/// and a key holder's manifest listing the pair twice. Below version 4 the two entries
/// are identical, so both file orders pass every comparison and are `Malformed`. At
/// version 4 each entry carries its record's hash: sealed in the order the sorted records
/// have, everything agrees and it is `Malformed`; sealed in the other order the hash
/// comparison refuses it first, as `Tampered(Manifest)`. A swap of the two records made
/// without the key changes nothing about either answer (records are compared as a sorted
/// set). No arrangement opens, in any version.
#[test]
fn two_records_of_one_id_and_stamp_listed_twice_open_in_no_version() {
    for (name, bytes) in files() {
        let version = VaultFile::parse(&bytes).unwrap().header.format_version;
        let mut v = unlock(&bytes).unwrap();
        v.set_device_id(device());
        let first_save = v.serialize();
        let second_save = v.serialize();
        let key = manifest_key(&second_save);
        let id = records(&second_save)[0].id;
        let earlier = records(&first_save)[0].clone();
        assert_eq!(earlier.id, id);
        assert_eq!(earlier.modified_at, records(&second_save)[0].modified_at);
        assert_ne!(earlier.ct, records(&second_save)[0].ct, "another nonce");

        let mut errors = Vec::new();
        for earlier_first in [true, false] {
            let body = rewrite(&second_save, |f| match earlier_first {
                true => f.items.insert(0, earlier.clone()),
                false => f.items.insert(1, earlier.clone()),
            });
            let sealed = sealed_over(&key, &body);
            let swapped = rewrite(&sealed, |f| f.items.swap(0, 1));
            let err = unlock(&sealed).unwrap_err();
            assert_eq!(
                unlock(&swapped).unwrap_err(),
                err,
                "{name}: the keyless swap"
            );
            let what = format!("{name}: earlier first {earlier_first}");
            assert_refused(&sealed, &second_save, &err, &what);
            errors.push(err);
        }
        errors.sort_by_key(|e| format!("{e:?}"));
        if version >= 4 {
            assert_eq!(errors, [not_increasing(), manifest()], "{name}");
        } else {
            assert_eq!(errors, [not_increasing(), not_increasing()], "{name}");
        }
    }
}

/// The rule reads the authenticated manifest only and binds neither the order nor the
/// position of the records: an honest file with its records reversed or rotated still
/// opens, in every version, to the same items.
#[test]
fn the_record_order_of_an_honest_file_is_still_free() {
    for (name, bytes) in files() {
        let honest = unlock(&bytes).unwrap();
        let reversed = rewrite(&bytes, |f| f.items.reverse());
        let rotated = rewrite(&bytes, |f| f.items.rotate_left(1));
        assert_ne!(records(&reversed)[0].id, records(&bytes)[0].id);
        for (what, file) in [("reversed", reversed), ("rotated", rotated)] {
            let v = unlock(&file).unwrap_or_else(|e| panic!("{name}, {what}: {e}"));
            assert_vaults_eq(&honest, &v);
        }
    }
}
