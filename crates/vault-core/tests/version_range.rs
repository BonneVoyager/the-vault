//! The range of format versions this build reads: exactly 5 (01 §1, §9; owner decision
//! 2026-12-22, `MIN_FORMAT_VERSION = 5` since 2026-12-23).
//!
//! A file whose prefix says 1 to 4 is a previous format. It is refused at parse with
//! `UnsupportedVersion(label)`, the same error and the same place as a label above
//! `FORMAT_VERSION` and as 0, on both parsers (`VaultFile::parse`, `LockedVault::parse`).
//! Every unlock takes a `LockedVault`, which has no other constructor, so no unlock path
//! (password, slot KEK, vault key) can be reached with such a file: no slot is tried, no
//! key is derived, nothing is decoded past the ten prefix bytes.
//!
//! Every committed fixture is at 5 (01 §9 "Fixtures"): the 17 genuine files of formats 1
//! to 4 (`v1-*` to `v4-*`) were deleted on 2026-12-23 (removal of formats 1 to 4, package
//! 12c), and the labels 1 to 4 are tried here on the files at 5, relabelled. With them went
//! `an_older_file_relabelled_5_parses_and_opens_nothing` (a genuine older body under the
//! label 5 parsed and opened nothing): what remains of it is that the version is bound
//! into every AAD, pinned by the known-answer vectors of `tests/pins_v5_codec.rs` and by
//! `format::tests::aad_layouts`.
//!
//! The order of the checks at the prefix (01 §1 "Versions read": the version is refused
//! "right after the magic and the 10-byte prefix", a shorter file being `Truncated` and a
//! wrong magic `BadMagic` first, "and before the header length is used"), as these tests
//! pin it: fewer than 4 bytes `Truncated`; the magic (`BadMagic`); fewer than the 10
//! prefix bytes `Truncated`; the version (`UnsupportedVersion`); then `header_len` against
//! the end of the file (`Truncated`) and everything else (`Malformed`). So a file of 6 to
//! 9 bytes is `Truncated` whatever its label says, and from 10 bytes on a label outside
//! the range is `UnsupportedVersion` whatever follows. (The one thing the spec leaves to
//! the code: of a wrong magic and a file of 4 to 9 bytes, the magic is reported.)

mod common;

use common::*;
use vault_core::format::{MIN_FORMAT_VERSION, PREFIX_LEN, VaultFile};
use vault_core::kdf::{MAX_M_COST_KIB, MAX_P_COST, MAX_T_COST};
use vault_core::{FORMAT_VERSION, LockedVault, MAGIC, SecretVec, Uuid, VaultError};

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");

/// Every `*.vault` file of the fixture folder with the version its prefix carries.
fn fixtures() -> Vec<(String, u16, Vec<u8>)> {
    let mut out: Vec<_> = std::fs::read_dir(FIXTURE_DIR)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".vault"))
        .map(|name| {
            let bytes = std::fs::read(format!("{FIXTURE_DIR}/{name}")).unwrap();
            assert_eq!(bytes[..4], MAGIC, "{name}");
            (name, u16::from_be_bytes([bytes[4], bytes[5]]), bytes)
        })
        .collect();
    out.sort();
    out
}

/// The labels of the four previous formats.
const OLDER: [u16; 4] = [1, 2, 3, 4];

/// Every committed fixture (all at 5) relabelled with each label 1 to 4: the files that
/// stand where the genuine files of formats 1 to 4 stood until 2026-12-23.
fn relabelled_fixtures() -> Vec<(String, u16, Vec<u8>)> {
    let mut out = Vec::new();
    for (name, label, bytes) in fixtures() {
        assert_eq!(label, FORMAT_VERSION, "{name}");
        for older in OLDER {
            out.push((
                format!("{name} relabelled {older}"),
                older,
                relabel(&bytes, older),
            ));
        }
    }
    out
}

fn refused(label: u16) -> VaultError {
    VaultError::UnsupportedVersion(label)
}

/// The verdict of every way into the crate that takes a vault file: the two parsers and,
/// through `LockedVault::parse` (the only way to a `LockedVault`), every unlock: the
/// password, a slot KEK and, with feature `sync`, a vault key (`holder`'s).
fn entry_points(bytes: &[u8]) -> Vec<(&'static str, Result<(), VaultError>)> {
    let kek = SecretVec::new(vec![0x5A; 32]);
    #[allow(unused_mut)]
    let mut out = vec![
        ("VaultFile::parse", VaultFile::parse(bytes).map(drop)),
        ("LockedVault::parse", LockedVault::parse(bytes).map(drop)),
        (
            "unlock",
            LockedVault::parse(bytes)
                .and_then(|l| l.unlock(&pw()))
                .map(drop),
        ),
        (
            "unlock_with_kek",
            LockedVault::parse(bytes)
                .and_then(|l| {
                    let slot = l.slots().next().map_or(Uuid::nil(), |(id, _)| id);
                    l.unlock_with_kek(slot, &kek)
                })
                .map(drop),
        ),
    ];
    #[cfg(feature = "sync")]
    out.push((
        "unlock_with_key",
        LockedVault::parse(bytes)
            .and_then(|l| l.unlock_with_key(&holder().export_vault_key(), device()))
            .map(drop),
    ));
    out
}

/// A vault whose key the vault-key path is tried with. Which key it is cannot matter for
/// a file that is refused before any key is used.
#[cfg(feature = "sync")]
fn holder() -> vault_core::UnlockedVault {
    unlock(include_bytes!("fixtures/v5-basic.vault")).unwrap()
}

fn assert_refused_everywhere(bytes: &[u8], label: u16, what: &str) {
    for (path, verdict) in entry_points(bytes) {
        assert_eq!(verdict, Err(refused(label)), "{what}: {path}");
    }
}

/// A populated file at 5 saved by this build.
fn good() -> Vec<u8> {
    let mut v = new_vault();
    populate(&mut v, 2);
    v.serialize()
}

#[test]
fn the_accepted_range_is_exactly_5() {
    assert_eq!(FORMAT_VERSION, 5);
    assert_eq!(MIN_FORMAT_VERSION, 5);
    assert_eq!(MIN_FORMAT_VERSION, FORMAT_VERSION);

    // Every value the two version bytes can take, on files that are valid at 5: one this
    // build just wrote and a committed one. Only 5 parses; every other label comes back
    // in the error, 0 and the labels of the four previous formats like any other.
    for (name, bytes) in [
        ("saved", good()),
        (
            "v5-basic",
            include_bytes!("fixtures/v5-basic.vault").to_vec(),
        ),
    ] {
        let mut file = bytes.clone();
        let mut accepted = Vec::new();
        for label in 0..=u16::MAX {
            file[4..6].copy_from_slice(&label.to_be_bytes());
            let (structural, locked) = (VaultFile::parse(&file), LockedVault::parse(&file));
            match label == FORMAT_VERSION {
                true => {
                    assert_eq!(structural.unwrap().header.format_version, label, "{name}");
                    assert_eq!(locked.unwrap().header().format_version, label, "{name}");
                    accepted.push(label);
                }
                false => {
                    assert_eq!(structural.unwrap_err(), refused(label), "{name} {label}");
                    assert_eq!(locked.unwrap_err(), refused(label), "{name} {label}");
                }
            }
        }
        assert_eq!(accepted, [5], "{name}");
        // The labels around the range, on every entry point.
        for label in [0, 1, 2, 3, 4, 6, 0x0500, u16::MAX] {
            assert_refused_everywhere(&relabel(&bytes, label), label, name);
        }
        for (path, verdict) in entry_points(&bytes) {
            match path {
                // A made-up KEK opens no slot; the file itself got through the parser.
                "unlock_with_kek" => assert_eq!(verdict, Err(VaultError::WrongPassword)),
                // `holder` is `v5-basic`: its key opens that file and not the other.
                "unlock_with_key" if name != "v5-basic" => {
                    assert_eq!(verdict, Err(VaultError::WrongPassword), "{name}")
                }
                _ => assert_eq!(verdict, Ok(()), "{name}: {path}"),
            }
        }
    }
}

/// Every label 1 to 4 on every committed file: each one is refused with that label by both
/// parsers and so by every unlock, and the refusal is about the label alone (the file's
/// name, password, slots and contents play no part: nothing past the prefix is read,
/// which [`the_prefix_is_checked_before_everything_after_it`] pins on the same files cut
/// short and overwritten). And no file in the folder is labelled anything but 5: each is
/// named `v5-…` and is read.
///
/// (Until 2026-12-23 `every_committed_file_below_5_is_refused_on_every_entry_point`, on
/// the 17 genuine files of formats 1 to 4, deleted that day.)
#[test]
fn every_label_1_to_4_on_every_committed_file_is_refused_on_every_entry_point() {
    let all = fixtures();
    assert!(!all.is_empty());
    for (name, label, bytes) in &all {
        assert_eq!(
            *label, FORMAT_VERSION,
            "{name}: no fixture is labelled other than 5"
        );
        assert!(name.starts_with("v5-"), "{name}");
        assert!(unlock(bytes).is_ok(), "{name}");
    }

    let relabelled = relabelled_fixtures();
    assert_eq!(relabelled.len(), 4 * all.len());
    for (name, label, bytes) in &relabelled {
        assert_eq!(&bytes[4..6], &label.to_be_bytes(), "{name}");
        assert_refused_everywhere(bytes, *label, name);
    }
}

/// The order of the checks (module doc, 01 §1). It is what makes the refusal of an older
/// label independent of everything the file holds after its tenth byte.
#[test]
fn the_prefix_is_checked_before_everything_after_it() {
    let prefix = |label: u16, header_len: u32| {
        let mut b = MAGIC.to_vec();
        b.extend_from_slice(&label.to_be_bytes());
        b.extend_from_slice(&header_len.to_be_bytes());
        assert_eq!(b.len(), PREFIX_LEN);
        b
    };
    let parse = |b: &[u8]| {
        let (structural, locked) = (VaultFile::parse(b), LockedVault::parse(b));
        let err = structural.unwrap_err();
        assert_eq!(locked.unwrap_err(), err, "the two parsers agree");
        err
    };

    for label in [0u16, 1, 2, 3, 4, 6, 0x0105, u16::MAX] {
        // Magic and version and nothing else, 6 bytes, and up to one byte short of the
        // prefix: the version is readable but the prefix is not whole. `Truncated`.
        for len in 6..PREFIX_LEN {
            assert_eq!(
                parse(&prefix(label, 0)[..len]),
                VaultError::Truncated,
                "label {label}, {len} bytes"
            );
        }
        // The whole prefix and nothing after it, whatever header length it declares:
        // the version is refused before `header_len` is looked at.
        for header_len in [0, 1, 300, u32::MAX] {
            assert_eq!(parse(&prefix(label, header_len)), refused(label));
        }
        // The prefix followed by bytes that are no header and no body.
        for garbage in [&[0xFFu8; 64][..], &[0u8; 64], b"not CBOR at all, 21 b"] {
            for header_len in [0, 8, 64, u32::MAX] {
                let mut b = prefix(label, header_len);
                b.extend_from_slice(garbage);
                assert_eq!(parse(&b), refused(label), "label {label}, {header_len}");
            }
        }
        // The magic is checked before the version: another magic is `BadMagic` whatever
        // the label, and a wrong label never turns a foreign file into "a previous
        // version of a vault".
        let mut foreign = prefix(label, 0);
        foreign[0] = b'X';
        assert_eq!(parse(&foreign), VaultError::BadMagic, "label {label}");
        assert_eq!(parse(&foreign[..6]), VaultError::BadMagic, "label {label}");
        assert_eq!(parse(&foreign[..3]), VaultError::Truncated, "label {label}");
    }

    // The same inputs under the label that is read: the checks after the version are
    // reached, so what is refused above by its label is refused here by its content.
    assert_eq!(parse(&prefix(5, 0)[..6]), VaultError::Truncated);
    assert_eq!(parse(&prefix(5, 300)), VaultError::Truncated);
    assert_eq!(parse(&prefix(5, u32::MAX)), VaultError::Truncated);
    assert!(matches!(parse(&prefix(5, 0)), VaultError::Malformed(_)));
    let mut garbage = prefix(5, 8);
    garbage.extend_from_slice(&[0xFF; 64]);
    assert!(matches!(parse(&garbage), VaultError::Malformed(_)));

    // Every committed file relabelled 1 to 4 (until 2026-12-23 the genuine older files),
    // cut at every length, and with everything after its prefix overwritten: under ten
    // bytes `Truncated` (`BadMagic` is impossible, the magic is right), from ten bytes on
    // its label and nothing else.
    for (name, label, bytes) in relabelled_fixtures() {
        for len in 0..bytes.len() {
            let expected = match len < PREFIX_LEN {
                true => VaultError::Truncated,
                false => refused(label),
            };
            assert_eq!(
                VaultFile::parse(&bytes[..len]).unwrap_err(),
                expected,
                "{name} cut at {len}"
            );
        }
        let mut overwritten = bytes.clone();
        overwritten[PREFIX_LEN..].fill(0xA5);
        assert_eq!(parse(&overwritten), refused(label), "{name}");
        overwritten[6..PREFIX_LEN].fill(0xFF);
        assert_eq!(parse(&overwritten), refused(label), "{name}");
    }
}

/// The refusal buys no key derivation. A header may ask for the most expensive Argon2id
/// the format allows (1 GiB, 16 passes, 64 lanes: many seconds and a gigabyte per
/// password try, 01 §2), and whoever can put a file in front of this build chooses those
/// numbers. For a file at 5 that cost is the user's own vault asking for it; a file
/// labelled as a previous format is one this build will never open, so it must not be
/// able to make it derive anything: the label is refused before the header is decoded,
/// and no unlock exists without a parsed file.
///
/// Asserted on the verdicts: a derivation that ran would end in `WrongPassword` (and take
/// the test from milliseconds to minutes), never in `UnsupportedVersion`.
#[test]
fn a_refused_label_costs_no_key_derivation() {
    let costly = rewrite(&good(), |f| {
        f.header.kdf.m_cost_kib = MAX_M_COST_KIB;
        f.header.kdf.t_cost = MAX_T_COST;
        f.header.kdf.p_cost = MAX_P_COST;
    });
    // At 5 the parser takes these parameters: they are within the format's range, so it
    // is the label alone that refuses the files below. (Not unlocked here: that is the
    // gigabyte.)
    let kdf = LockedVault::parse(&costly).unwrap().kdf_params().clone();
    assert_eq!(
        (kdf.m_cost_kib, kdf.t_cost, kdf.p_cost),
        (1_048_576, 16, 64)
    );

    for label in [4, 3, 2, 1, 0, 6] {
        assert_refused_everywhere(&relabel(&costly, label), label, "costly header");
    }
}

/// The vaults at 5 this crate can hold: a new one and every committed file at 5.
fn vaults_at_5() -> Vec<(String, vault_core::UnlockedVault)> {
    let mut vaults = vec![("new".to_owned(), new_vault())];
    for (name, label, bytes) in fixtures() {
        if label == FORMAT_VERSION {
            vaults.push((name, unlock(&bytes).unwrap()));
        }
    }
    for (name, v) in &mut vaults {
        v.set_device_id(device());
        assert_eq!(v.header().format_version, 5, "{name}");
    }
    vaults
}

/// Nothing this build writes carries a label below 5, so it never produces a file it
/// refuses to read:
///
/// - `create` makes a vault at 5, a vault can only be opened at 5 (above), and `serialize`
///   writes the vault's version;
/// - no public call changes a vault's version (`upgrade_format`, the one call that did,
///   was removed on 2026-12-23, and its test `upgrade_format_changes_nothing_at_5` with it);
/// - `VaultFile::to_bytes`, the structural writer, writes whatever label its `header`
///   field holds (the field is public and the writer checks nothing; since 2026-12-23 it
///   writes the one header shape under any label, `key_epoch` included, see
///   `tests/codec_only_5.rs`). It holds no key, so
///   it seals nothing under the lower label, and the result is refused on the way back
///   in.
#[test]
fn nothing_this_build_writes_is_labelled_below_5() {
    for (name, v) in vaults_at_5() {
        let saved = v.serialize();
        assert_eq!(&saved[4..6], &[0, 5], "{name}");
        assert_eq!(v.serialized_len(), saved.len(), "{name}");

        for label in 1..FORMAT_VERSION {
            let lowered = rewrite(&saved, |f| f.header.format_version = label);
            assert_eq!(&lowered[4..6], &label.to_be_bytes(), "{name}");
            assert_refused_everywhere(&lowered, label, &name);
        }
    }
}
