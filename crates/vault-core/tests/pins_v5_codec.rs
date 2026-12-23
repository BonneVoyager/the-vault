//! Byte-level pins of how this build READS and RE-ENCODES every format 5 fixture, so that
//! deleting the code of formats 1 to 4 (codec branches in `format.rs`, read-time branches
//! in `lineage.rs` and `vault.rs`, encoder branches) is provably without effect on files at
//! 5. Like `tests/fixtures_v5.rs` this file reads no fixture below 5, calls no
//! `upgrade_format`, does not use `tests/common` and must keep passing once formats 1 to 4
//! are gone.
//!
//! Keys and plaintexts are reached through the spec, not through the crate: the password
//! slot is opened with Argon2id and the slot AAD of 01 §2, the subkeys are HKDF-SHA256 of
//! 01 §3, and every record is decrypted under the AAD of 01 §4 as written out below
//! (`spec_*_aad`). The crate's own AAD builders are then compared with those.
//!
//! What is pinned per fixture (`PINS`): the SHA-256 of the header as stored, of every
//! decrypted item record plaintext in file order, of the decrypted manifest plaintext, and
//! of a dump of the unlocked vault after the read-time normalisation (`dump_vault`). Golden
//! values are hashes only; nothing here prints a key, a value, a value id or a dump. The
//! stored payloads are all in normal form already, so the read-time rules are pinned
//! separately, by feeding each payload back out of normal form
//! (`payloads_out_of_normal_form_read_back_to_the_stored_ones`).
//!
//! Regenerating: `cargo test -p vault-core --test pins_v5_codec print_the_table --
//! --ignored --nocapture` prints the whole table (an ignored test that compares nothing).
//! Every other test compares every literal whatever the environment holds, and checks
//! that it compared each row of its column (`Goldens`, review of the pins 2026-12-22;
//! before that `PINS_PRINT` switched every comparison off). The fixtures are frozen, so a
//! literal changes only when the READ or the ENCODER changes: a changed literal needs a
//! dated reason in a comment next to it.

use ciborium::Value;
use sha2::{Digest, Sha256};
use vault_core::format::{self, Header, VaultFile};
use vault_core::{LockedVault, Rev, SecretString, TamperKind, Uuid, VaultError};
use zeroize::Zeroizing;

/// The spec-side keys, record plaintexts and the dump (moved to a shared file, unchanged,
/// 2026-12-22, for `pins_v5_merge.rs`).
#[path = "common/v5_pins.rs"]
mod v5_pins;
use v5_pins::*;

// ---------------------------------------------------------------------------------------
// The golden table.
// ---------------------------------------------------------------------------------------

struct Pin {
    name: &'static str,
    /// SHA-256 of the header bytes as stored.
    header: &'static str,
    /// SHA-256 of each decrypted item record plaintext, file order.
    records: &'static [&'static str],
    /// SHA-256 of the decrypted manifest plaintext.
    manifest: &'static str,
    /// `(record index, SHA-256 of the re-encoded plaintext)` for each stored record the
    /// current decoder plus encoder does NOT reproduce byte for byte (none on 2026-12-22).
    reencoded: &'static [(usize, &'static str)],
    /// SHA-256 of `dump_vault` after unlock.
    dump: &'static str,
}

/// Generated 2026-12-22 from the fixtures as committed by package 1 (`PINS_PRINT=1`).
#[rustfmt::skip]
const PINS: &[Pin] = &[
    Pin { name: "v5-basic", reencoded: &[],
        header: "da2ef7c9b87538ddae9bb6dd295d4fb6257e432a03003b42f4510186aac50f67",
        manifest: "49960af8da1061f803285ebda44d07261f83a90289ec703e76a56057130a56b9",
        dump: "ccfb246a8df2ce54269369b81e63ea895a407542a6235c0d010b0b9824da3961",
        records: &[
            "50e88ce957428731a86d69726cb04279f7f5b9fac3750d73d114a0e718fb1b5e",
            "e901dc8605bc785c986631abc6141ffb0de9084d3ac86ab7bbc8d4a0339fc425",
        ] },
    // 2026-12-22: package 4d, the base of the in-crate fleets at 5 committed (new row).
    Pin { name: "v5-fleet", reencoded: &[],
        header: "3557b689a0b0766aef4140c6159cee56cb2e0bdca806274a4801ab444bad4d88",
        manifest: "10033a549480983e002bcc3d09fa11a56943db051f4b2fbd53a2dbf357eb210c",
        dump: "482e52f480f7b4b1976b8ef958afd24f5e78ee6a8cf89cbf72ddb8b40193313c",
        records: &[
            "42efc12ba4db6aebbfc275ae0ffe735343af9a25f8008f737d77a51592db75c9",
            "2aa39333a5fbc3abb5d13e152fa78e8d98b4015fa4ee9761f54d13297ce7a7ec",
            "c4a360f9b97003e4de9beffd8cd682f7e68a877b44cc148fbe588dd93f850237",
        ] },
    Pin { name: "v5-from-v1-attach", reencoded: &[],
        header: "c44bc9287a854b78ddc884d714ad29353df7710c318fbb17ec37578f24f25d8e",
        manifest: "e4ead2a7f641f9f8a6acb3e13d63f1dfd5f7d0378c449a08b53e691e5f46b41a",
        dump: "39aad6a53701511318c50d0bd367e34a1dd740813f8537afca8f06e01f0e900f",
        records: &[
            "414cc5c4a7900d2eb4745416389a8098d1c9a0ddf9dc6a512fdf50773c841c9e",
        ] },
    Pin { name: "v5-from-v1-basic", reencoded: &[],
        header: "cd6c734661c2080825359b4ecf1f1817a26eb36f9cf1416dfa723bd37b4a5032",
        manifest: "92c4bf6ce9e40b61b918e229a18b77c446c61d889c06ed0bec95146fabe99259",
        dump: "8a2cdb58c54d0e56a77acbfc24d4d5931c4d4728008a0bc9d323a8b2fb1e7783",
        records: &[
            "b291d5930a4a62f8402c24df26a3d0a49245678c31b0dde37f06d06baeb179a9",
            "886bf7f44058c463b4c799f77450ee95a08029e05b5c99aefbbda4de82d864bc",
            "4e362bc2118d702538f0f57f9b4c0b9f9fffcb48890764b55fbde3d3c4c474e1",
        ] },
    Pin { name: "v5-from-v1-icon", reencoded: &[],
        header: "04c64d26bee89a8db3bbf6d92118608d0b551af427bb3afb27e2c9d1e1ef8b76",
        manifest: "b978b15d3efa25108f9f9027b62d5cffc5017b7468162f3ec343a53f4368c702",
        dump: "134a00695a39b2b4919f401c247808a2339a0dd915bf347c5a83ece7c87f853f",
        records: &[
            "49dc439c30cac38cb3043f1ee3cfb0b967adbb09ecb26dc657fd6a7fe3405dc4",
            "8ff3a8c7941fe030c602ccfdd57b831ce5fee10345e7d8920f8062952ff4d410",
            "ee7c0933be798dfc3cc6b08f615c48eb006f9e60f993705accc8349607998b20",
        ] },
    Pin { name: "v5-from-v2-field-icon", reencoded: &[],
        header: "899c1352677979952bb0bfa8e94b60fbcd4cc2e0f3a785eb6ed5ddaae02be216",
        manifest: "e622dddf2ec54dcbaae445c0cc8668857212b8f4abd5f05f949c2b0382cae06f",
        dump: "6bcfd7c0d1457b40bcfe7c6985ca1abe598d4563fc6f172739a41205b03574fe",
        records: &[
            "01692ff7465417342facd8b0441d6e154fedaccb575d934a6b19ff4c7e45663e",
        ] },
    Pin { name: "v5-from-v2-trash-legacy", reencoded: &[],
        header: "3fb631dbd202e7fdccc07233c25587829a9b68f816429ffb73d6a46c47e5e257",
        manifest: "6a73c62bce712e2c9e24994855159731fa40b96ccac45e7c0a4fdad63fc0fff3",
        dump: "479e0f761978268efb91681ce126b10e49fff6392d22d59e9953f62f31a698fa",
        records: &[
            "ecc6e78fbfeb58c400882b3449a4353307683b2e847b5acb0f7615fb503e93e8",
            "1acaae0ab2ea5345bd1d4d6be63051196be0247233d50f400cb57d93a57dca30",
            "f2670b4295438a401b6042c10e83443bb4979d41d3bebd12a928eb7bd0e56205",
        ] },
    Pin { name: "v5-from-v3-meta", reencoded: &[],
        header: "734c40fcc7b87ea7f40724ba752979d20de715827dac8ee1fb1cec6f7b41cbf0",
        manifest: "7fb2a770b93f35b5d87fc506e9ceab883a00386ceb200588dfe8c66bc6be353d",
        // 2026-12-22: review of the pins, record-level and manifest-level keys added to the dump.
        dump: "e668a6e08caf247a434caf985b86f4dedd099f3652acc8f929a1909b2235e359",
        records: &[
            "513e64c1fca2475330735ca479683bacebc23d6121870d2d1a061de6ef184081",
        ] },
    Pin { name: "v5-from-v4-basic", reencoded: &[],
        header: "a3fbd0517023f8c1d6421c2eae826f1f421ce82f05191c3439a8b7bf35bfa8d4",
        manifest: "b7e74c747abadbe54619031cff57a7cc9136f9de5f3ba5d6b417c1589557ee14",
        dump: "560ae4c4d3596535f205aa863b8b777a3b6153d528bbd5a59ff0e57c7e904e65",
        records: &[
            "44657761e94b0e86789f34c49d7215504a9cc2ead4f23c2edb11f4a2df8d6b51",
            "9ead624bcb7a39e88da664891c68bf8140c510108ef4ade310a92e64a3a5a91b",
        ] },
    Pin { name: "v5-from-v4-epoch", reencoded: &[],
        header: "c672990655df7f062fecb2e0e2fef6caada267aa477163eb1e90522567a43d5e",
        manifest: "f7b85d0f53ba35798e037c1a3a59a132acdb33954311d446a485d07bb4ae59df",
        dump: "3f0e64e56114083415f14c095e8ce93fa4594efbebbe50f406c7e1c649e091d0",
        records: &[
            "a598dddb5bd82ec529a6a19f14f773ac373c9cb321bd9253db8e80afbddf000e",
        ] },
    Pin { name: "v5-from-v4-meta", reencoded: &[],
        header: "dcaca1090ae65e8f22cc6d2e6601df9f1695403a46827a9000677c32ab1893e4",
        manifest: "55223d1b359a090bf0ac39c579008a4cf06dc603475d3ecbeae20684622e27f2",
        // 2026-12-22: review of the pins, record-level and manifest-level keys added to the dump.
        dump: "29762e93a863a774f7705bd4c8f73ab165068cf4bd2ec0cbfa9c2eca67b442e9",
        records: &[
            "19ac25ef12296afec842cf5e62522982dddf22072004f8e9d40998bc3eef38f0",
        ] },
    Pin { name: "v5-history", reencoded: &[],
        header: "c9bb8e232a50b3aa77a5917c8b9a1650eee9ab1dd009c9631d5bc080dbb2bd09",
        manifest: "b5dea4336ffa03ffd93bd500bb9d9274a0177bebdc96b556c4dc705a5f9ad4e5",
        dump: "563b4ca8c15e82b6629101517250af31a74102814de26bbfaaf0bdf3c7bc5586",
        records: &[
            "e333beb73cf67c78ab2408eb5b97f07ef801ff45fad792aa16960b5f5aef60f5",
            "3d0ac74959882b4b94d90558c79472f8363740e406d1d44e531af0f5d72adcbb",
            "3604bb626fa2980ed261b12ea907b45a5ebcd5c6a675b52d7617c166f6fedb10",
            "7606af14d943cb4b1d8bba1b71a672455bb8e6585313f0faf26cd8b95b7f7d0e",
        ] },
    Pin { name: "v5-meta", reencoded: &[],
        header: "756ba90f2c3ceeee91537a0aa12306af65274a7ca6facb2cd9260135e1bc87c5",
        manifest: "b71ba70bff7c2ffd0ca2434010614eb90bed68089e0b4118c3f40b14ee643eb2",
        // 2026-12-22: review of the pins, record-level and manifest-level keys added to the dump.
        dump: "9f4a53b3deab24b3c80315852d0d69877a87cd5f786ba77a7e59b0fc48d57deb",
        records: &[
            "aba34d9aaa22fad86e45d7d64b66870a26980dc11c4fabbe6b8f7cb7342f5b3a",
        ] },
    // 2026-12-22: package 4d, the base of the in-crate format 5 tests committed (new row).
    Pin { name: "v5-rich", reencoded: &[],
        header: "9598626e7008d6cae3e2b9e991c3d2f806ee39c46a1e7e0c25f2477ef0b89f1d",
        manifest: "0aaeda941d21e8b7018058f4c9c582ef3fcfcd186943d891cf2a0043cd6cbed7",
        dump: "d80312a1513ed2136501bad84ea7b52ec342839f7d747673c5dddca0154b8bd2",
        records: &[
            "c02e36a300fdca49528773056892149db7b520ea65ef6b70b382a2c380ddc270",
            "0f0ed473af33b970c9ba2c9bf0891602dc9a53e9e9cc48e696ee8784e902dc47",
            "a82e06b2f42a876bd6a8865d1188080162b64c5446af647ad3a785e2ffd29e5f",
        ] },
    Pin { name: "v5-twin-a", reencoded: &[],
        header: "cb8f65a32ed6f320e14b8da733b062a940a8f199e9e9f3ef3b7fa71eeb55762a",
        manifest: "4bd8fe211b928065452672b9e715bf61dca90a6612585e6f46b1f73d5a23b147",
        dump: "b66ab6d152b97182a3c86bacee9a4d57911ca3c7315ee915e8466d283d12ef22",
        records: &[
            "4888cf1665e4f9e5662996b0cbbad914cc7fe7eb00504c3816e9676c04377759",
            "14ca9371809725fe772a1c98a23ed9fe7b6254c97406da1a84448ede1d995a19",
            "1c779492798be352a51e49c74af887c5ef7b8e1c66468cc1ea001ed3f24fbf92",
            "37b78750a7021c965da757cbad6a841eab5b1ddda46c1f5e19357226b39661a7",
            "422edf5f86eec0b316126c55f4f1ab9b57ba4edc1508e78bb3ed98766e926721",
        ] },
    Pin { name: "v5-twin-b", reencoded: &[],
        header: "ca2bb329b2a89c741d9a28eb8f5c2be43866085d4cbe13b2de9d243c45dae82f",
        manifest: "1b52085e6d26b4f2fdcbde3ee514b1fbab4fede4f91df2a784af61663d9687a2",
        dump: "2d350c1dd3c910b4c0aae570a03195916a677873e4fdebbca897efd251432c82",
        records: &[
            "469d2e099025100488678c4f26acc8df4d2c7abf3f6b3d870243bd33bfd356f7",
            "36e7db82cbfb50157fc01fa55e07f2ce3b9a8b5dc3fa61cd7aff1d2964677939",
            "1c779492798be352a51e49c74af887c5ef7b8e1c66468cc1ea001ed3f24fbf92",
            "55ceb2a2b9ec6b6435895fa7cb38b8cdbf421b3454fa6173832c61e4580846dc",
        ] },
    Pin { name: "v5-twin-base", reencoded: &[],
        header: "a86d4515d4d53a2ff641f9a0df8b6c2163085f65e650915c5bfea3a5810daf81",
        manifest: "f9d8608c1c88532e1c398740aba8303c9a90d1b4e17cf999a40f7e97cf605e54",
        dump: "e4cf4f664f64e811a0251db8aa51bbfeadb062b1143d56d3ffcb61f359dd8ce0",
        records: &[
            "32efb6ac643ec9f85adb24a7a984ea28987355a6b3ff7fe2b09325acdd23669d",
            "14ca9371809725fe772a1c98a23ed9fe7b6254c97406da1a84448ede1d995a19",
            "1c779492798be352a51e49c74af887c5ef7b8e1c66468cc1ea001ed3f24fbf92",
            "37b78750a7021c965da757cbad6a841eab5b1ddda46c1f5e19357226b39661a7",
        ] },
    // 2026-12-23: `v5-unstamped` committed (new row; its records are `v5-basic`'s).
    Pin { name: "v5-unstamped", reencoded: &[],
        header: "58bb18d1c5687b2b119ce30ae66c29e6235dbb2554de3f5f3651ba2936d8de2e",
        manifest: "a372d80470a1bd3e4bd9c468cf882ac5d7793dc6377a841f94dd458ed4d43168",
        dump: "32f35df856bf475eb47ffeb1c8d486a0fd0ced9b5c7249977178711ab6ef2b90",
        records: &[
            "50e88ce957428731a86d69726cb04279f7f5b9fac3750d73d114a0e718fb1b5e",
            "e901dc8605bc785c986631abc6141ffb0de9084d3ac86ab7bbc8d4a0339fc425",
        ] },
];

/// Decode then encode a stored item plaintext with the current codec.
fn reencode(file: &VaultFile, index: usize, plain: &[u8]) -> Plain {
    let r = &file.items[index];
    let item = format::decode_item_plain(plain, r.id, r.modified_at, V5).unwrap();
    format::encode_item_plain_for(V5, &item)
}

/// Byte strings compared by hash, so a failure never prints their content.
fn same(a: &[u8], b: &[u8], what: &str) {
    assert_eq!(sha(a), sha(b), "{what}");
}

/// The names of the `v5-*.vault` files in the fixture directory, sorted.
fn v5_names_on_disk() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(DIR)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_file())
        .filter_map(|p| {
            p.file_name()?
                .to_str()?
                .strip_suffix(".vault")
                .map(str::to_owned)
        })
        .filter(|n| n.starts_with("v5-"))
        .collect();
    names.sort();
    names
}

fn pin(name: &str) -> &'static Pin {
    PINS.iter().find(|p| p.name == name).unwrap()
}

/// One column of `PINS` as golden rows keyed by fixture name.
fn column(what: &str, value: impl Fn(&Pin) -> String) -> Goldens {
    let rows = PINS.iter().map(|p| (p.name.to_owned(), value(p)));
    Goldens::new(what, rows, false)
}

/// Which test compares which column of `PINS`; each must still exist and still compare.
#[test]
fn every_column_of_the_table_is_compared_by_a_test() {
    let source = include_str!("pins_v5_codec.rs");
    for (test, call) in [
        (
            "headers_and_record_maps_reencode_byte_for_byte",
            "column(\"header\"",
        ),
        (
            "record_plaintexts_are_pinned_and_reencode_byte_for_byte",
            "column(\"records\"",
        ),
        (
            "record_plaintexts_are_pinned_and_reencode_byte_for_byte",
            "column(\"manifest\"",
        ),
        (
            "record_plaintexts_are_pinned_and_reencode_byte_for_byte",
            "\"reencoded\"",
        ),
        (
            "the_normalised_state_after_unlock_is_pinned",
            "column(\"dump\"",
        ),
        (
            "aads_are_the_spec_constructions_and_bind_record_vault_and_version",
            "\"reordered\"",
        ),
        (
            "the_table_names_every_format_5_fixture",
            "assert_eq!(v5_names_on_disk(), named)",
        ),
    ] {
        assert_owned_by_a_test(source, test, call);
    }
}

/// Prints the table; compares nothing, so it is ignored and never part of a run that is
/// meant to check (`--ignored` to run it).
#[test]
#[ignore = "prints the golden table, compares nothing"]
fn print_the_table() {
    for name in v5_names_on_disk() {
        let fx = Fx::load(&name);
        let (plains, manifest) = fx.plains(&fx.file, fx.header_bytes());
        let odd: Vec<String> = (0..plains.len())
            .filter_map(|i| {
                let again = reencode(&fx.file, i, &plains[i]);
                (again[..] != plains[i][..]).then(|| format!("({i}, {:?})", sha(&again)))
            })
            .collect();
        println!(
            "    Pin {{ name: {name:?}, reencoded: &[{}],",
            odd.join(", ")
        );
        println!("        header: {:?},", sha(fx.header_bytes()));
        println!("        manifest: {:?},", sha(&manifest));
        println!("        dump: {:?},", dump_vault(&Fx::unlock(&fx.bytes)));
        println!("        records: &[");
        plains
            .iter()
            .for_each(|p| println!("            {:?},", sha(p)));
        println!("        ] }},");
    }
}

/// Every `v5-*` fixture is in the table and nothing else is; every fixture at version 5 is
/// named `v5-*`, so a new one cannot escape the pins by its name.
#[test]
fn the_table_names_every_format_5_fixture() {
    let mut named: Vec<&str> = PINS.iter().map(|p| p.name).collect();
    named.sort_unstable();
    assert_eq!(v5_names_on_disk(), named);
    for path in std::fs::read_dir(DIR).unwrap().map(|e| e.unwrap().path()) {
        let bytes = std::fs::read(&path).unwrap_or_default();
        if path.extension().is_some_and(|x| x == "vault") && bytes.get(4..6) == Some(&[0, 5]) {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            assert!(name.starts_with("v5-"), "{name} is at version 5");
        }
    }
}

/// Point 1, and the outer layer whole: the header as stored is pinned and re-encodes byte
/// for byte through `Header::from_bytes`/`to_bytes`, after `VaultFile::parse` (whose
/// `to_bytes` also gives back the whole file: prefix, every record map, manifest record)
/// and after unlock; `Header::digest` is the SHA-256 of those bytes (01 §4 version 3).
#[test]
fn headers_and_record_maps_reencode_byte_for_byte() {
    let mut header = column("header", |p| p.header.to_owned());
    for name in v5_names_on_disk() {
        let fx = Fx::load(&name);
        let stored = fx.header_bytes();
        header.check(&name, &sha(stored));
        let parsed = Header::from_bytes(stored, V5).unwrap().to_bytes();
        same(&parsed, stored, &format!("{name}: header re-encoded"));
        same(
            &fx.file.header.to_bytes(),
            stored,
            &format!("{name}: header after parse"),
        );
        same(
            &fx.file.to_bytes(),
            &fx.bytes,
            &format!("{name}: file after parse"),
        );
        same(
            &fx.file.header.digest().unwrap(),
            &Sha256::digest(stored),
            &name,
        );
        let v = Fx::unlock(&fx.bytes);
        same(
            &v.header().to_bytes(),
            stored,
            &format!("{name}: header after unlock"),
        );
    }
}

/// Points 2 and 3: every decrypted plaintext is pinned; decoding it (the read-time
/// normalisation included) and encoding it again gives the stored bytes, or the pinned
/// exception, and is a fixpoint; the manifest payload round-trips too; the unlocked vault
/// holds exactly what the per-record decoder yields.
#[test]
fn record_plaintexts_are_pinned_and_reencode_byte_for_byte() {
    let mut records = column("records", |p| p.records.join(" "));
    let mut manifests = column("manifest", |p| p.manifest.to_owned());
    let odd = PINS.iter().flat_map(|p| {
        let row = |(i, h): &(usize, &str)| (format!("{} record {i}", p.name), (*h).to_owned());
        p.reencoded.iter().map(row)
    });
    let mut reencoded = Goldens::new("reencoded", odd, false);
    for name in v5_names_on_disk() {
        let (fx, pin) = (Fx::load(&name), pin(&name));
        let (plains, manifest) = fx.plains(&fx.file, fx.header_bytes());
        let hashes: Vec<String> = plains.iter().map(|p| sha(p)).collect();
        records.check(&name, &hashes.join(" "));
        manifests.check(&name, &sha(&manifest));
        let mut decoded = Vec::new();
        for (i, plain) in plains.iter().enumerate() {
            let again = reencode(&fx.file, i, plain);
            match pin.reencoded.iter().find(|(j, _)| *j == i) {
                None => same(&again, plain, &format!("{name}: record {i} re-encoded")),
                Some(_) => reencoded.check(&format!("{name} record {i}"), &sha(&again)),
            }
            same(
                &reencode(&fx.file, i, &again),
                &again,
                &format!("{name}: {i} fixpoint"),
            );
            let r = &fx.file.items[i];
            decoded.push(format::decode_item_plain(plain, r.id, r.modified_at, V5).unwrap());
        }
        let entries = format::decode_manifest_for(V5, &manifest).unwrap();
        same(&format::encode_manifest_entries(&entries), &manifest, &name);
        decoded.sort_by_key(|i| i.id);
        let v = Fx::unlock(&fx.bytes);
        let keys = OuterKeys::of_file(&fx.file);
        assert_eq!(
            dump_hash_with(v.header(), decoded.iter(), &keys),
            dump_vault(&v),
            "{name}"
        );
    }
}

/// Point 4: the AADs the crate binds are the spec constructions (the slot AAD inside
/// `keys`), and a record's ciphertext does not authenticate under another record's AAD,
/// another vault id or another version. Through the public API: ciphertexts swapped between
/// two records are `Tampered(Item)`, another vault id opens nothing, and whole records in
/// another order open to the same state (01 §4: the record order is not bound).
#[test]
fn aads_are_the_spec_constructions_and_bind_record_vault_and_version() {
    let pw = SecretString::new(PASSWORD.into());
    let unlock = |f: &VaultFile| LockedVault::parse(&f.to_bytes()).and_then(|l| l.unlock(&pw));
    let several = PINS.iter().filter(|p| p.records.len() > 1);
    let rows = several.map(|p| (p.name.to_owned(), p.dump.to_owned()));
    let mut reordered_dump = Goldens::new("reordered", rows, false);
    for name in v5_names_on_disk() {
        let fx = Fx::load(&name);
        let (h, items, m) = (&fx.file.header, &fx.file.items, &fx.file.manifest);
        let n = u32::try_from(items.len()).unwrap();
        let (first, k) = (&items[0], items.len() - 1);
        for r in [first, &items[k]] {
            let crate_aad = format::item_aad(V5, h.vault_id, r.id, r.modified_at);
            same(
                &crate_aad,
                &spec_item_aad(h.vault_id, r.id, r.modified_at, V5),
                &name,
            );
        }
        let record_digest = format::manifest_record_digest(V5, &m.extras);
        let crate_aad = format::manifest_aad(
            V5,
            h.vault_id,
            n,
            h.digest().as_ref(),
            record_digest.as_ref(),
        );
        let spec = spec_manifest_aad(h.vault_id, n, fx.header_bytes(), &m.extras);
        same(&crate_aad, &spec, &format!("{name}: manifest AAD"));

        let mut other_id = *first.id.as_bytes();
        other_id[15] ^= 1;
        let elsewhere = match k {
            0 => (Uuid::from_bytes(other_id), first.modified_at),
            _ => (items[k].id, items[k].modified_at),
        };
        let mut other_vault = *h.vault_id.as_bytes();
        other_vault[0] ^= 1;
        let other_vault = Uuid::from_bytes(other_vault);
        let own = (first.id, first.modified_at);
        for (vault, (id, at), version) in [
            (h.vault_id, elsewhere, V5),
            (other_vault, own, V5),
            (h.vault_id, own, 4),
        ] {
            let aad = spec_item_aad(vault, id, at, version);
            let opened = open(&fx.item_key, &first.nonce, &aad, &first.ct);
            assert!(opened.is_none(), "{name}: record 0 opens elsewhere");
        }
        if k > 0 {
            let mut swapped = fx.file.clone();
            (swapped.items[0].nonce, swapped.items[k].nonce) = (items[k].nonce, first.nonce);
            (swapped.items[0].ct, swapped.items[k].ct) = (items[k].ct.clone(), first.ct.clone());
            let err = unlock(&swapped).err();
            assert!(
                err == Some(VaultError::Tampered(TamperKind::Item(first.id))),
                "{name}"
            );
            let mut reordered = fx.file.clone();
            reordered.items.reverse();
            let dump = dump_vault(&unlock(&reordered).unwrap());
            reordered_dump.check(&name, &dump);
        }
        let mut moved = fx.file.clone();
        moved.header.vault_id = other_vault;
        assert!(
            unlock(&moved).err() == Some(VaultError::WrongPassword),
            "{name}"
        );
    }
}

/// Point 5: what an unlock yields after the read-time normalisation, pinned as a hash of
/// `dump_vault`. The probe checks that the dump reads a value id's own bytes.
#[test]
fn the_normalised_state_after_unlock_is_pinned() {
    assert!(rev_bytes(&Rev::from_bytes([0x5A; 16]))[..] == [0x5A; 16]);
    let mut dumps = column("dump", |p| p.dump.to_owned());
    for name in v5_names_on_disk() {
        let fx = Fx::load(&name);
        dumps.check(&name, &dump_vault(&Fx::unlock(&fx.bytes)));
    }
}

/// Point 6: a save without an edit changes only the nonces, the ciphertexts and the record
/// hashes the manifest carries for them. The prefix and header bytes, the record order,
/// ids, stamps and record-level keys, every plaintext, the other manifest entry elements,
/// the manifest record's keys and the length are those stored; a reopen yields the same
/// state, and a save of the reopened vault the same again.
///
/// 2026-12-23: `v5-unstamped`, the one header at 5 without `slots_modified_at` /
/// `slots_device_id`, is written by its first save with the stamp 1 by the saving device
/// (`Uuid::nil()` here: none is set), as every save stamps a never-stamped header; that
/// is the whole of its difference. Every other fixture's header is written as stored.
#[test]
fn a_save_without_edits_changes_only_nonces_and_record_hashes() {
    for name in v5_names_on_disk() {
        let fx = Fx::load(&name);
        let (plains, manifest) = fx.plains(&fx.file, fx.header_bytes());
        let old = format::decode_manifest_for(V5, &manifest).unwrap();
        let mut written = fx.file.header.clone();
        if written.slots_modified_at.is_none() {
            assert_eq!(name, "v5-unstamped", "the one fixture without the stamp");
            assert_eq!(written.slots_device_id, None, "{name}");
            (written.slots_modified_at, written.slots_device_id) = (Some(1), Some(Uuid::nil()));
        }
        let header = written.to_bytes();
        let prefix = [
            &fx.bytes[..6],
            &u32::try_from(header.len()).unwrap().to_be_bytes()[..],
            &header,
        ]
        .concat();
        let length = fx.bytes.len() - fx.header_bytes().len() + header.len();
        let first = Fx::unlock(&fx.bytes);
        let state = dump_hash_with(
            &written,
            first.items_including_deleted(),
            &OuterKeys::of_vault(&first),
        );
        let mut saved = first.serialize();
        for round in 0..2 {
            let what = format!("{name}, save {round}");
            let file = VaultFile::parse(&saved).unwrap();
            assert_eq!(saved.len(), length, "{what}: length");
            same(&saved[..prefix.len()], &prefix, &format!("{what}: header"));
            let (again, again_manifest) = fx.plains(&file, &header);
            assert_eq!(file.items.len(), fx.file.items.len(), "{what}");
            for (i, (new, old)) in file.items.iter().zip(&fx.file.items).enumerate() {
                assert_eq!(
                    (new.id, new.modified_at),
                    (old.id, old.modified_at),
                    "{what}"
                );
                assert!(new.extras == old.extras, "{what}: record {i} keys");
                assert!(new.nonce != old.nonce, "{what}: record {i} fresh nonce");
                same(
                    &again[i],
                    &plains[i],
                    &format!("{what}: record {i} plaintext"),
                );
            }
            assert!(file.manifest.extras == fx.file.manifest.extras, "{what}");
            let new = format::decode_manifest_for(V5, &again_manifest).unwrap();
            assert_eq!(old.len(), new.len(), "{what}");
            for (o, (n, r)) in old.iter().zip(new.iter().zip(&file.items)) {
                let (o3, n3) = ((o.id, o.modified_at), (n.id, n.modified_at));
                assert!(
                    o3 == n3 && o.extras_digest == n.extras_digest,
                    "{what}: {}",
                    o.id
                );
                assert!(
                    n.record_hash == format::record_hash(V5, &r.nonce, &r.ct),
                    "{what}"
                );
            }
            let reopened = Fx::unlock(&saved);
            assert_eq!(dump_vault(&reopened), state, "{what}: state");
            saved = reopened.serialize();
        }
    }
}

fn get<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

fn list<'a>(map: &'a [(Value, Value)], key: &str) -> &'a [Value] {
    get(map, key)
        .and_then(Value::as_array)
        .map_or(&[], Vec::as_slice)
}

/// A history entry map in canonical key order (01 §4: `rev, value, field_id, replaced_at`).
fn history_entry(rev: Value, at: u64) -> Value {
    let text = |s: &str| Value::Text(s.into());
    Value::Map(vec![
        (text("rev"), rev),
        (text("value"), text("injected")),
        (text("replaced_at"), Value::from(at)),
    ])
}

/// Point 5, the read-time rules themselves. Every stored payload is already in normal form,
/// so the pins above still hold with the whole read-time normalisation switched off
/// (measured 2026-12-22). Here each payload reaches the decoder out of normal form, built
/// from its own content: `history`, `removed_history`, `removed_history_ids`,
/// `attachments` and every `prior` reversed, the first entry and the first marker repeated,
/// an entry under the item's first marker, and an entry that the first legacy
/// `removed_history` stamp removes (history-form id: UUIDv5 of the item id over `"h" ||
/// stamp_be64 || value`, 01 §9 and design §3). Decoding then encoding must give back the
/// stored payload byte for byte. Not covered by any fixture, here or above: the clamps, the
/// caps, and the field-form marker rule of 2026-12-19 (in-crate `lineage` tests hold them).
///
/// Every stored `removed_history` holds one stamp, so its reversal alone moved nothing
/// (review of the pins, 2026-12-22): a payload that has one first gets a second stamp, one
/// below its oldest, in its place (newest first). That payload is itself in normal form
/// (it re-encodes byte for byte, so the stamp removes no entry), and the scrambled one must
/// read back to it.
#[test]
fn payloads_out_of_normal_form_read_back_to_the_stored_ones() {
    let (mut changed, mut by_marker, mut by_legacy, mut by_second) = (0, 0, 0, 0);
    for name in v5_names_on_disk() {
        let fx = Fx::load(&name);
        let (plains, _) = fx.plains(&fx.file, fx.header_bytes());
        for (i, plain) in plains.iter().enumerate() {
            let Ok(Value::Map(mut m)) = ciborium::from_reader::<Value, _>(&plain[..]) else {
                panic!("{name}: record {i} payload is a map")
            };
            let mut expected = plain.clone();
            let stamps = m
                .iter_mut()
                .find(|(k, _)| k.as_text() == Some("removed_history"));
            if let Some((_, Value::Array(stamps))) =
                stamps.filter(|(_, v)| v.as_array().is_some_and(|a| !a.is_empty()))
            {
                let oldest = stamps.last().and_then(Value::as_integer).unwrap();
                stamps.push(Value::from(u64::try_from(oldest).unwrap() - 1));
                let mut second = Zeroizing::new(Vec::new());
                ciborium::into_writer(&Value::Map(m.clone()), &mut *second).unwrap();
                let what = format!("{name}: record {i} with a second legacy stamp");
                same(&reencode(&fx.file, i, &second), &second, &what);
                (expected, by_second) = (second, by_second + 1);
            }
            let marker = list(&m, "removed_history_ids")
                .first()
                .and_then(Value::as_map);
            let marker = marker.and_then(|mk| get(mk, "rev")).cloned();
            let legacy = list(&m, "removed_history")
                .first()
                .and_then(Value::as_integer);
            let legacy = legacy.map(|n| u64::try_from(n).unwrap());
            for (k, v) in &mut m {
                let (Some(key), Value::Array(a)) = (k.as_text(), v) else {
                    continue;
                };
                if matches!(key, "history" | "removed_history_ids") && !a.is_empty() {
                    a.push(a[0].clone());
                }
                if key == "history" {
                    if let Some(rev) = marker.clone() {
                        a.push(history_entry(rev, 0));
                        by_marker += 1;
                    }
                    if let Some(at) = legacy {
                        let id = fx.file.items[i].id;
                        let name = [&b"h"[..], &at.to_be_bytes(), b"injected"].concat();
                        let rev = Value::Bytes(Uuid::new_v5(&id, &name).as_bytes().to_vec());
                        a.push(history_entry(rev, at));
                        by_legacy += 1;
                    }
                }
                if key == "fields" {
                    for f in a.iter_mut().filter_map(Value::as_map_mut) {
                        for (_, p) in f.iter_mut().filter(|(k, _)| k.as_text() == Some("prior")) {
                            p.as_array_mut().unwrap().reverse();
                        }
                    }
                }
                let normalised = [
                    "history",
                    "removed_history",
                    "removed_history_ids",
                    "attachments",
                ];
                if normalised.contains(&key) {
                    a.reverse();
                }
            }
            let mut scrambled = Zeroizing::new(Vec::new());
            ciborium::into_writer(&Value::Map(m), &mut *scrambled).unwrap();
            changed += usize::from(scrambled[..] != expected[..]);
            let again = reencode(&fx.file, i, &scrambled);
            same(
                &again,
                &expected,
                &format!("{name}: record {i} from out of normal form"),
            );
        }
    }
    // Not vacuous: on 2026-12-22, 8 payloads changed, 2 marker and 4 legacy injections, and
    // 4 payloads got a second legacy stamp.
    assert!(
        changed >= 8 && by_marker >= 2 && by_legacy >= 4 && by_second >= 4,
        "{changed} {by_marker} {by_legacy} {by_second}"
    );
}
