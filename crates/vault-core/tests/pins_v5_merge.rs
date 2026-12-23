//! What this build DOES when it merges, restores and edits the format 5 files that carry an
//! older past (`v5-twin-base`, `v5-twin-a`, `v5-twin-b`, `v5-history`; 01 §9), so that the
//! deletion of formats 1 to 4 (the cross-version merge, the frozen format 4 merge, the
//! version branches in `merge/five.rs`, `restore.rs`, `lineage.rs` and `vault.rs`) is
//! provably without effect on two files at 5. Package 3 of 12 (2026-12-22).
//!
//! Like `pins_v5_codec.rs` this file reads no fixture below 5, calls no `upgrade_format`,
//! does not use `tests/common/mod.rs` and does not call the frozen `vault_core::merge`. It
//! merges as vault-sync does (`UnlockedVault::merge_from` on two unlocked vaults) and
//! restores through `restore_content_from`; vault-core has no verbatim restore.
//!
//! Golden values are SHA-256 hex of the dump of `common/v5_pins.rs` (the normalised state,
//! shared with package 2) or of record plaintexts decrypted under the spec AADs, and short
//! literals (`MergeReport`, `RestoreReport`, facts written with `D`/`R` for a derived or a
//! random value id and stamps relative to `T0`). Value ids a write or a restore draws at
//! random are replaced in the dump by their order of first appearance (`masked`), and each
//! such result is computed twice and compared. Nothing here prints a key, a value or a
//! value id; a failure prints two hashes or two literals.
//!
//! `GOLDEN` is split into one part per test, named after it. Every literal is compared on
//! every run, and a test fails unless it compared each row of its part (`Goldens` in
//! `common/v5_pins.rs`; `every_part_of_the_table_is_compared_by_its_test` checks that each
//! part's test still exists). Regenerating: `PINS_PRINT=1 cargo test -p vault-core --test
//! pins_v5_merge -- --nocapture --test-threads=1` also prints every golden as a table line
//! and reports the mismatches at the end of each test, which still FAILS (review of the
//! pins, 2026-12-22: before that the variable switched every comparison off). The fixtures
//! are frozen, so a literal changes only when the merge, the restore, a mutator or the read
//! changes: **a changed literal needs a dated reason in a comment next to it.**

use std::collections::BTreeSet;
use std::sync::Mutex;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ciborium::Value;
use sha2::{Digest, Sha256};
use vault_core::format::{self, VaultFile};
use vault_core::{
    ExposeSecret, Item, LockedVault, MergeReport, Millis, RestoreSource, Rev, SecretString,
    SecretVec, SlotKind, UnlockedVault, Uuid, VaultError,
};

#[path = "common/v5_pins.rs"]
mod v5_pins;
use v5_pins::*;

const T0: Millis = 1_700_000_000_000;
/// The clock of every mutator call (past every stamp in the four files).
const NOW: Millis = T0 + 400;
/// The clock of every restore.
const RESTORE_AT: Millis = T0 + 500;
const DEVICE: Uuid = Uuid::from_u128(0x5E5E_5E5E_5E5E_5E5E_5E5E_5E5E_5E5E_5E5E);
const BASE: &str = "v5-twin-base";
const A: &str = "v5-twin-a";
const B: &str = "v5-twin-b";
const HISTORY: &str = "v5-history";
const FOUR: [&str; 4] = [BASE, A, B, HISTORY];
const LOGIN: &str = "Shared login";

/// Generated 2026-12-22 from the fixtures as committed by package 1 (`PINS_PRINT=1`).
#[rustfmt::skip]
const GOLDEN: &[(&str, &[(&str, &str)])] = &[
    ("golden_merges_of_every_pair_in_both_orders", &[
        ("base+a dump", "b66ab6d152b97182a3c86bacee9a4d57911ca3c7315ee915e8466d283d12ef22"),
        ("base+a login", "live m +322 by 7a; history [password D+321, pin D+304, password D+303]; markers [D+322,D+322]; legacy [+301]; password R+321 [D+303]; pin D+304 []; removed_fields 1"),
        ("base+a header", "cb8f65a32ed6f320e14b8da733b062a940a8f199e9e9f3ef3b7fa71eeb55762a = a"),
        ("base+a records", "4888cf1665e4f9e5662996b0cbbad914cc7fe7eb00504c3816e9676c04377759 14ca9371809725fe772a1c98a23ed9fe7b6254c97406da1a84448ede1d995a19 1c779492798be352a51e49c74af887c5ef7b8e1c66468cc1ea001ed3f24fbf92 37b78750a7021c965da757cbad6a841eab5b1ddda46c1f5e19357226b39661a7 422edf5f86eec0b316126c55f4f1ab9b57ba4edc1508e78bb3ed98766e926721"),
        ("base<-a", "MergeReport { added: 1, updated: 1, deleted: 0, unchanged: 3, header_updated: true }"),
        ("a<-base", "MergeReport { added: 0, updated: 0, deleted: 0, unchanged: 5, header_updated: false }"),
        ("base+b dump", "2d350c1dd3c910b4c0aae570a03195916a677873e4fdebbca897efd251432c82"),
        ("base+b login", "live m +325 by 7b; history [password D+325, pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password R+325 [D+303]; pin D+304 []; removed_fields 1"),
        ("base+b header", "ca2bb329b2a89c741d9a28eb8f5c2be43866085d4cbe13b2de9d243c45dae82f = b"),
        ("base+b records", "469d2e099025100488678c4f26acc8df4d2c7abf3f6b3d870243bd33bfd356f7 36e7db82cbfb50157fc01fa55e07f2ce3b9a8b5dc3fa61cd7aff1d2964677939 1c779492798be352a51e49c74af887c5ef7b8e1c66468cc1ea001ed3f24fbf92 55ceb2a2b9ec6b6435895fa7cb38b8cdbf421b3454fa6173832c61e4580846dc"),
        ("base<-b", "MergeReport { added: 0, updated: 2, deleted: 1, unchanged: 1, header_updated: true }"),
        ("b<-base", "MergeReport { added: 0, updated: 0, deleted: 0, unchanged: 4, header_updated: false }"),
        ("a+b dump", "e35fc572a583f608c736b1d487e328738d7470fe05e07bb5eb3da78ed2ce16ea"),
        ("a+b login", "live m +326 by 7b; history [password R+325, password D+325, pin D+304, password D+303]; markers [D+322,D+322]; legacy [+301]; password R+325 [R+321,D+303]; pin D+304 []; removed_fields 1"),
        ("a+b header", "ca2bb329b2a89c741d9a28eb8f5c2be43866085d4cbe13b2de9d243c45dae82f = b"),
        ("a+b records", "8058eceac369f6d5b28fc965b28f02a05e38276ae327c02189971a0ba4c33ce4 36e7db82cbfb50157fc01fa55e07f2ce3b9a8b5dc3fa61cd7aff1d2964677939 1c779492798be352a51e49c74af887c5ef7b8e1c66468cc1ea001ed3f24fbf92 55ceb2a2b9ec6b6435895fa7cb38b8cdbf421b3454fa6173832c61e4580846dc 422edf5f86eec0b316126c55f4f1ab9b57ba4edc1508e78bb3ed98766e926721"),
        ("a<-b", "MergeReport { added: 0, updated: 2, deleted: 1, unchanged: 2, header_updated: true }"),
        ("b<-a", "MergeReport { added: 1, updated: 1, deleted: 0, unchanged: 3, header_updated: false }"),
        ("history+base dump", "9f5ec8a8cfe524889b6e080f1916a4d76f8f391f020af32ab9953103fcdec4f5"),
        ("history+base login", "live m +307 by 70; history [pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password D+303 []; pin D+304 []; removed_fields 1"),
        ("history+base header", "c9bb8e232a50b3aa77a5917c8b9a1650eee9ab1dd009c9631d5bc080dbb2bd09 = history"),
        ("history+base records", "e333beb73cf67c78ab2408eb5b97f07ef801ff45fad792aa16960b5f5aef60f5 3d0ac74959882b4b94d90558c79472f8363740e406d1d44e531af0f5d72adcbb 3604bb626fa2980ed261b12ea907b45a5ebcd5c6a675b52d7617c166f6fedb10 7606af14d943cb4b1d8bba1b71a672455bb8e6585313f0faf26cd8b95b7f7d0e 32efb6ac643ec9f85adb24a7a984ea28987355a6b3ff7fe2b09325acdd23669d 14ca9371809725fe772a1c98a23ed9fe7b6254c97406da1a84448ede1d995a19 1c779492798be352a51e49c74af887c5ef7b8e1c66468cc1ea001ed3f24fbf92 37b78750a7021c965da757cbad6a841eab5b1ddda46c1f5e19357226b39661a7"),
        ("history<-base", "MergeReport { added: 4, updated: 0, deleted: 0, unchanged: 4, header_updated: false }"),
        ("base<-history", "MergeReport { added: 4, updated: 0, deleted: 0, unchanged: 4, header_updated: true }"),
        ("history+a dump", "e95a9cd6d85056872c5fb528aa43f54fe78ccfc509390bb56fd76f5763c256ae"),
        ("history+a login", "live m +322 by 7a; history [password D+321, pin D+304, password D+303]; markers [D+322,D+322]; legacy [+301]; password R+321 [D+303]; pin D+304 []; removed_fields 1"),
        ("history+a header", "c9bb8e232a50b3aa77a5917c8b9a1650eee9ab1dd009c9631d5bc080dbb2bd09 = history"),
        ("history+a records", "e333beb73cf67c78ab2408eb5b97f07ef801ff45fad792aa16960b5f5aef60f5 3d0ac74959882b4b94d90558c79472f8363740e406d1d44e531af0f5d72adcbb 3604bb626fa2980ed261b12ea907b45a5ebcd5c6a675b52d7617c166f6fedb10 7606af14d943cb4b1d8bba1b71a672455bb8e6585313f0faf26cd8b95b7f7d0e 4888cf1665e4f9e5662996b0cbbad914cc7fe7eb00504c3816e9676c04377759 14ca9371809725fe772a1c98a23ed9fe7b6254c97406da1a84448ede1d995a19 1c779492798be352a51e49c74af887c5ef7b8e1c66468cc1ea001ed3f24fbf92 37b78750a7021c965da757cbad6a841eab5b1ddda46c1f5e19357226b39661a7 422edf5f86eec0b316126c55f4f1ab9b57ba4edc1508e78bb3ed98766e926721"),
        ("history<-a", "MergeReport { added: 5, updated: 0, deleted: 0, unchanged: 4, header_updated: false }"),
        ("a<-history", "MergeReport { added: 4, updated: 0, deleted: 0, unchanged: 5, header_updated: true }"),
        ("history+b dump", "9e1920b40e33d82c8e0160ed37167e63e8593e9c18a04554925bd10087eebc48"),
        ("history+b login", "live m +325 by 7b; history [password D+325, pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password R+325 [D+303]; pin D+304 []; removed_fields 1"),
        ("history+b header", "c9bb8e232a50b3aa77a5917c8b9a1650eee9ab1dd009c9631d5bc080dbb2bd09 = history"),
        ("history+b records", "e333beb73cf67c78ab2408eb5b97f07ef801ff45fad792aa16960b5f5aef60f5 3d0ac74959882b4b94d90558c79472f8363740e406d1d44e531af0f5d72adcbb 3604bb626fa2980ed261b12ea907b45a5ebcd5c6a675b52d7617c166f6fedb10 7606af14d943cb4b1d8bba1b71a672455bb8e6585313f0faf26cd8b95b7f7d0e 469d2e099025100488678c4f26acc8df4d2c7abf3f6b3d870243bd33bfd356f7 36e7db82cbfb50157fc01fa55e07f2ce3b9a8b5dc3fa61cd7aff1d2964677939 1c779492798be352a51e49c74af887c5ef7b8e1c66468cc1ea001ed3f24fbf92 55ceb2a2b9ec6b6435895fa7cb38b8cdbf421b3454fa6173832c61e4580846dc"),
        ("history<-b", "MergeReport { added: 4, updated: 0, deleted: 0, unchanged: 4, header_updated: false }"),
        ("b<-history", "MergeReport { added: 4, updated: 0, deleted: 0, unchanged: 4, header_updated: true }"),
    ]),
    ("golden_restores_between_the_twins", &[
        ("a<=b dump", "c052dcbc9b5f1eef13f8368ba65832da7cb1b2f43b34e6f5ffd07106b9889519 new 2"),
        ("a<=b report", "RestoreReport { restored: 2, revived: 0, trashed: 2, unchanged: 0, stamp: 1700000000500 }"),
        ("a<=b login", "live m +500 by 5e; history [password R+500, password D+325, pin D+304, password D+303]; markers [D+322,D+322]; legacy [+301]; password R+500 [R+321,D+303]; pin D+500 []; removed_fields 1"),
        ("a<=b then <-a", "MergeReport { added: 0, updated: 0, deleted: 0, unchanged: 5, header_updated: false }"),
        ("a<=b then <-b", "MergeReport { added: 0, updated: 2, deleted: 0, unchanged: 3, header_updated: true }"),
        ("b<=a dump", "d46ef202211c69dc46cd492a29884880df61e35c7814e1e0c49b002c5af88a44 new 3"),
        ("b<=a report", "RestoreReport { restored: 2, revived: 2, trashed: 0, unchanged: 0, stamp: 1700000000500 }"),
        ("b<=a login", "live m +500 by 5e; history [password R+500, password D+325, pin D+304, password D+303]; markers [D+322,D+322]; legacy [+301]; password R+500 [R+325,D+303]; pin D+500 []; removed_fields 1"),
        ("b<=a then <-b", "MergeReport { added: 0, updated: 0, deleted: 0, unchanged: 5, header_updated: false }"),
        ("b<=a then <-a", "MergeReport { added: 0, updated: 2, deleted: 0, unchanged: 3, header_updated: false }"),
        ("a<=base dump", "57e5d5679f9c6b8aace4ea6b0793f916f1ee6dda730b22d6b0356bb826029a3a new 1"),
        ("a<=base report", "RestoreReport { restored: 1, revived: 0, trashed: 1, unchanged: 2, stamp: 1700000000500 }"),
        ("a<=base login", "live m +500 by 5e; history [password R+500, password D+321, pin D+304, password D+303]; markers [D+322,D+322]; legacy [+301]; password R+500 [R+321,D+303]; pin D+500 []; removed_fields 1"),
        ("a<=base then <-a", "MergeReport { added: 0, updated: 0, deleted: 0, unchanged: 5, header_updated: false }"),
        ("a<=base then <-base", "MergeReport { added: 0, updated: 0, deleted: 0, unchanged: 5, header_updated: false }"),
        ("b<=base dump", "89d7c0dd55efc3213b253bacb322ba27bcfa757c6156b067f20aaf8ab579d2fd new 2"),
        ("b<=base report", "RestoreReport { restored: 2, revived: 1, trashed: 0, unchanged: 0, stamp: 1700000000500 }"),
        ("b<=base login", "live m +500 by 5e; history [password R+500, password D+325, pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password R+500 [R+325,D+303]; pin D+500 []; removed_fields 1"),
        ("b<=base then <-b", "MergeReport { added: 0, updated: 0, deleted: 0, unchanged: 4, header_updated: false }"),
        ("b<=base then <-base", "MergeReport { added: 0, updated: 0, deleted: 0, unchanged: 4, header_updated: false }"),
    ]),
    ("the_field_form_marker_rule_on_upgraded_content", &[
        ("field form", "0 (MergeReport { added: 0, updated: 2, deleted: 1, unchanged: 2, header_updated: true }, MergeReport { added: 1, updated: 1, deleted: 0, unchanged: 3, header_updated: false }); 1 (MergeReport { added: 0, updated: 2, deleted: 1, unchanged: 2, header_updated: true }, MergeReport { added: 1, updated: 1, deleted: 0, unchanged: 3, header_updated: false })"),
    ]),
    ("the_history_and_lineage_caps_on_upgraded_content", &[
        ("caps trail", "1: 3 (3 D) prior 1 (1 D) to +303; 8: 10 (3 D) prior 8 (1 D) to +303; 9: 10 (2 D) prior 9 (1 D) to +303; 10: 10 (1 D) prior 10 (1 D) to +303; 32: 10 (0 D) prior 32 (1 D) to +303; 33: 10 (0 D) prior 32 (0 D) to +401; 34: 10 (0 D) prior 32 (0 D) to +402; 35: 10 (0 D) prior 32 (0 D) to +403"),
        ("caps dump", "101cd6690e4f7719221b11d29154bb05b34971b0beed345d69bd48c5e6a1bb09 new 33"),
        ("caps login", "live m +435 by 5e; history [password R+435, password R+434, password R+433, password R+432, password R+431, password R+430, password R+429, password R+428, password R+427, password R+426, pin D+304]; markers []; legacy [+301]; password R+435 [R+434,R+433,R+432,R+431,R+430,R+429,R+428,R+427,R+426,R+425,R+424,R+423,R+422,R+421,R+420,R+419,R+418,R+417,R+416,R+415,R+414,R+413,R+412,R+411,R+410,R+409,R+408,R+407,R+406,R+405,R+404,R+403]; pin D+304 []; removed_fields 1"),
    ]),
    ("the_marker_cap_on_upgraded_content", &[
        ("marker cap", "MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 3, header_updated: false }; 256 markers, oldest +401,+411"),
        ("marker cap dump", "94c7083c2b69ed3159f2237c515807811df1df0be3fad940ae9a56f4614a3af9 new 256"),
    ]),
    ("the_mutators_on_upgraded_content", &[
        ("base login", "live m +307 by 70; history [pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password D+303 []; pin D+304 []; removed_fields 1"),
        ("set password dump", "1538037252d083077b0ac18d7acb3071b2547fce760cd49da03fd7ff03d24735 new 1"),
        ("set password login", "items 4; live m +400 by 5e; history [password D+400, pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password R+400 [D+303]; pin D+304 []; removed_fields 1"),
        ("delete +302 dump", "610e75327ad5c8a3f825e557387c962ebe9b1045bdb75ff5394efeff148546ce new 0"),
        ("delete +302 login", "items 4; live m +400 by 5e; history [pin D+304, password D+303]; markers [D+400,D+400]; legacy [+301]; password D+303 []; pin D+304 []; removed_fields 1"),
        ("delete +303 by stamp dump", "00ae144fce51d061ea96d9abcf04cda86eda988ec1d4eadcc7af644617649575 new 0"),
        ("delete +303 by stamp login", "items 4; live m +400 by 5e; history [pin D+304, password D+302]; markers [D+400,D+400]; legacy [+301]; password D+303 []; pin D+304 []; removed_fields 1"),
        ("delete password history dump", "6fb1e3d40b2fcc2fa11b07bcf8fccb4bd96a5afab80dabfc007ab416727b0fef new 0"),
        ("delete password history login", "items 4; live m +401 by 5e; history [pin D+304]; markers [D+401,D+401,D+400,D+400]; legacy [+301]; password D+303 []; pin D+304 []; removed_fields 1"),
        ("clear history dump", "a51df065c11728708d547518e2ead1e0c9cef1f6e318b5032e1c93da3cdb3d47 new 0"),
        ("clear history login", "items 4; live m +400 by 5e; history []; markers [D+400,D+400,D+400,D+400,D+400,D+400]; legacy [+301]; password D+303 []; pin D+304 []; removed_fields 1"),
        ("remove password dump", "16e66200e1ac17b141b19baad6f50d6aea69b81587b14c450ebc980590f3bcae new 0"),
        ("remove password login", "items 4; live m +400 by 5e; history [pin D+304, gone D+303, gone D+302]; markers []; legacy [+301]; pin D+304 []; removed_fields 2"),
        ("trash dump", "464e241c8892d45149fb77879deeca1c726a17fe2a28b9f97bfbac7be998ef4c new 0"),
        ("trash login", "items 4; deleted +400 trash true m +400 by 5e; history [pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password D+303 []; pin D+304 []; removed_fields 1"),
        ("trash and recover dump", "1406136d1206ca360f0eb087b9c1a4ef6bc7fc1527f80712678a3c7b968fe2c1 new 0"),
        ("trash and recover login", "items 4; live m +401 by 5e; history [pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password D+303 []; pin D+304 []; removed_fields 1"),
        ("purge at +302 dump", "65d03a5778c41f246df225ebe80b3df9006cab1e4260c39c7e0ac370ca96ce97 new 0"),
        ("purge at +302 login", "items 4; live m +307 by 70; history [pin D+304, password D+303, password D+302]; markers []; legacy []; password D+303 []; pin D+304 []; removed_fields 1"),
        ("delete +302 then purge dump", "90a917e01317c0bb19a7108a7d99fec853a98c8429b9b226af70abfe9ff939e3 new 0"),
        ("delete +302 then purge login", "items 3; live m +400 by 5e; history [pin D+304, password D+303]; markers []; legacy []; password D+303 []; pin D+304 []; removed_fields 0"),
        // Added 2026-12-22, review of the pins.
        ("delete +302 then a stale copy dump", "26a15613fbc461b5bbe5d8e7c44477c7b8f0ecfc7d00647f6e583389e254e50f new 1"),
        ("delete +302 then a stale copy login", "items 4; live m +401 by 5e; history [pin D+304, password D+303, password R+302]; markers [D+400,D+400]; legacy [+301]; password D+303 []; pin D+304 []; removed_fields 1"),
    ]),
    ("the_stamp_clamps_on_upgraded_content", &[
        ("clamps", "7925be27b13314c595092dab7e4d529b85df73f546ea3a24bc2fdc268413b150 +321"),
    ]),
    ("ties_and_legacy_stamps_from_two_pasts_at_format_4", &[
        ("tie merge", "value tie title tie device 70; (MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 3, header_updated: false }, MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 3, header_updated: false })"),
        ("tie login", "live m +308 by 70; history [pin D+304, password D+303, password D+303, password D+302]; markers []; legacy [+301]; password D+303 [D+303]; pin D+304 []; removed_fields 1"),
        ("tie dump", "595fc668b28354ac8b06b8b5d517429184880b146591b812fc2529e7ac513887"),
        ("legacy merge", "value base title base device 70; (MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 3, header_updated: false }, MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 3, header_updated: false })"),
        ("legacy login", "live m +308 by 70; history [pin D+304, password D+303]; markers []; legacy [+302,+301]; password D+303 []; pin D+304 []; removed_fields 1"),
        ("legacy dump", "898b83c39b177335d66cfc469f291b37e64d98e923b20b3bbbcf0de0e699a534"),
        // Added 2026-12-22, review of the pins.
        ("tie restore base<=tie", "live m +500 by 5e; history [password D+500, pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password R+500 [D+303]; pin D+500 []; removed_fields 1; RestoreReport { restored: 1, revived: 0, trashed: 0, unchanged: 2, stamp: 1700000000500 }"),
        ("tie restore base<=tie dump", "9112a322457d1e8d606142d85e5b95081b5f0cbac2b99099713e06009a8ad928 new 1"),
        ("tie restore tie<=base", "live m +500 by 5e; history [password D+500, pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password R+500 [D+303]; pin D+500 []; removed_fields 1; RestoreReport { restored: 1, revived: 0, trashed: 0, unchanged: 2, stamp: 1700000000500 }"),
        ("tie restore tie<=base dump", "0467a2e0f53671cbcb854ef59212b04b951d0ea7106b80fb4986f36c8698d51b new 1"),
        ("legacy restore base<=legacy", "live m +500 by 5e; history [pin D+304, password D+303]; markers []; legacy [+302,+301]; password D+500 []; pin D+500 []; removed_fields 1; RestoreReport { restored: 0, revived: 0, trashed: 0, unchanged: 3, stamp: 1700000000500 }"),
        ("legacy restore base<=legacy dump", "3194e3a84fa9f957aebb2306eda66c4701d1c581f77e89c2ee936bcb561f0b5f new 0"),
        ("legacy restore legacy<=base", "live m +500 by 5e; history [pin D+304, password D+303]; markers []; legacy [+302,+301]; password D+500 []; pin D+500 []; removed_fields 1; RestoreReport { restored: 0, revived: 0, trashed: 0, unchanged: 3, stamp: 1700000000500 }"),
        ("legacy restore legacy<=base dump", "3194e3a84fa9f957aebb2306eda66c4701d1c581f77e89c2ee936bcb561f0b5f new 0"),
        ("ordinary merge", "value ordinary title base device 7c; (MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 3, header_updated: false }, MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 3, header_updated: false })"),
        ("ordinary login", "live m +309 by 7c; history [password D+308, pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password D+308 [D+303]; pin D+304 []; removed_fields 1"),
        ("ordinary dump", "5b85baad60b012070cdbc42a65c5c629b134f8c7df027ed853773538a252b873"),
        ("ordinary restore base<=ordinary", "live m +500 by 5e; history [password D+500, password D+308, pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password R+500 [D+303]; pin D+500 []; removed_fields 1; RestoreReport { restored: 1, revived: 0, trashed: 0, unchanged: 2, stamp: 1700000000500 }"),
        ("ordinary restore base<=ordinary dump", "8312b5bdb8e287f7ace5dff370a34a59ac61458c7229890de9a11d3aec60334f new 1"),
        ("ordinary restore ordinary<=base", "live m +500 by 5e; history [password D+500, password D+308, pin D+304, password D+303, password D+302]; markers []; legacy [+301]; password R+500 [D+308]; pin D+500 []; removed_fields 1; RestoreReport { restored: 1, revived: 0, trashed: 0, unchanged: 2, stamp: 1700000000500 }"),
        ("ordinary restore ordinary<=base dump", "fdd04a890fc324be7e90c14b6bca8375d9fe2c47a0c83eca8c96ba7892c32f7e new 1"),
    ]),
    ("a_derived_entry_without_a_field_marks_every_free_secret_field", &[
        // Added 2026-12-22, review of the pins.
        ("read", "live m +223 by 11; history [password D+221, PIN code D+214, password D+213, - D+200]; markers [D+222,D+222]; legacy [+211]; password R+221 [D+213]; PIN code D+223 []; removed_fields 0"),
        ("deleted", "live m +400 by 5e; history [password D+221, PIN code D+214, password D+213]; markers [D+400,D+400,D+400,D+222,D+222]; legacy [+211]; password R+221 [D+213]; PIN code D+223 []; removed_fields 0"),
        ("deleted dump", "45a2181e6031d17837915e8d404fc4959d4b8a2905ba394bf245106e7a258b7a new 0"),
        ("merged back", "live m +400 by 5e; history [password D+221, PIN code D+214, password D+213]; markers [D+400,D+400,D+400,D+222,D+222]; legacy [+211]; password R+221 [D+213]; PIN code D+223 []; removed_fields 0; (MergeReport { added: 0, updated: 0, deleted: 0, unchanged: 4, header_updated: false }, MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 3, header_updated: false })"),
    ]),
    ("unset_attribute_stamps_are_pinned_when_a_merge_restamps", &[
        // Added 2026-12-22, review of the pins.
        ("stored", "m +3 T - F - G - I -"),
        ("merge", "m +4 T +3 F +3 G +3 I +3 favorite true; (MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 2, header_updated: false }, MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 2, header_updated: false })"),
        ("merge dump", "79c5570c534d0b947dd5153cd1df2ecc01bd0d617d24d1798e7dfe191b0ad9ed"),
        ("set_field", "m +400 T +3 F +3 G +3 I +3"),
        ("update title", "m +400 T +400 F +3 G +3 I +3"),
    ]),
    ("record_level_keys_through_a_merge_and_a_restore_at_5", &[
        // Added 2026-12-22, review of the pins.
        ("merge", "keys other / other; (MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 0, header_updated: false }, MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 0, header_updated: false })"),
        ("merge dump", "a1a9cda7ee72394e673bed323c88d9ca73846da5dd4e33f05f226fb53e11a439"),
        ("stored<=other", "keys other; RestoreReport { restored: 0, revived: 0, trashed: 0, unchanged: 1, stamp: 1700000000500 }"),
        ("other<=stored", "keys stored; RestoreReport { restored: 0, revived: 0, trashed: 0, unchanged: 1, stamp: 1700000000500 }"),
    ]),
    ("removed_fields_leave_their_entries_to_one_group_of_ten", &[
        // Added 2026-12-22, review of the pins.
        ("password first trail", "history [11, 11, 10] in memory, 10 after a save, 10 after two"),
        ("password first groups", "fields 1 dead-field entries 10 id-less 0 total 10"),
        ("password first login", "live m +421 by 5e; history [gone R+412, gone R+411, gone R+410, gone R+409, gone R+408, gone R+407, gone R+406, gone R+405, gone R+404, gone R+403]; markers []; legacy [+301]; ; removed_fields 3"),
        ("password first dump", "172db55af14d07f392fccde45fee64710150d283bb554872fd1a95ffdab35155 new 10"),
        ("pin first trail", "history [11, 11, 10] in memory, 10 after a save, 10 after two"),
        ("pin first groups", "fields 1 dead-field entries 10 id-less 0 total 10"),
        ("pin first login", "live m +421 by 5e; history [gone R+412, gone R+411, gone R+410, gone R+409, gone R+408, gone R+407, gone R+406, gone R+405, gone R+404, gone R+403]; markers []; legacy [+301]; ; removed_fields 3"),
        ("pin first dump", "bea9212137ca2fd7ca51676ae6cff2130b54b2a666e57bf9e03772199995796a new 10"),
    ]),
    ("the_marker_cap_keeps_a_field_form_marker_the_other_side_still_needs", &[
        // Added 2026-12-22, review of the pins.
        ("cap", "MergeReport { added: 0, updated: 1, deleted: 0, unchanged: 3, header_updated: false }; 256 markers (3 D), oldest D+400,D+400,D+402,R+416"),
        ("cap dump", "f9b9e2669ac62f232fd0db585326aa8c5db311dbd5c4715cf9e1a9a3720f2382 new 254"),
    ]),
];

/// The part of `GOLDEN` that the test named `test` owns, as a `Goldens`: every row is
/// compared on every run and the test fails unless it compared each of them.
fn goldens(test: &str) -> Goldens {
    let part = GOLDEN.iter().find(|(t, _)| *t == test);
    let rows = part
        .unwrap_or_else(|| panic!("no part of GOLDEN for {test}"))
        .1;
    Goldens::new(
        test,
        rows.iter().map(|(l, v)| ((*l).to_owned(), (*v).to_owned())),
        true,
    )
}

/// Each part of `GOLDEN` is owned by a test of this file that still exists, is still a
/// test and still compares it (review of the pins, 2026-12-22).
#[test]
fn every_part_of_the_table_is_compared_by_its_test() {
    let source = include_str!("pins_v5_merge.rs");
    let mut tests = BTreeSet::new();
    for (test, rows) in GOLDEN {
        assert!(tests.insert(*test), "{test}: two parts");
        assert_owned_by_a_test(source, test, &format!("goldens(\"{test}\")"));
        let labels: BTreeSet<&str> = rows.iter().map(|(l, _)| *l).collect();
        assert_eq!(labels.len(), rows.len(), "{test}: a label twice");
    }
}

fn short(name: &str) -> &str {
    let name = name.strip_prefix("v5-").unwrap_or(name);
    name.strip_prefix("twin-").unwrap_or(name)
}

/// The password KEK of a header's KDF salt, derived once per salt (Argon2 is the slow part
/// of every open; a merged vault may carry either input's header).
fn kek(file: &VaultFile) -> SecretVec<u8> {
    static CACHE: Mutex<Vec<([u8; 32], Key)>> = Mutex::new(Vec::new());
    let k = &file.header.kdf;
    let mut cache = CACHE.lock().unwrap();
    if let Some((_, kek)) = cache.iter().find(|(salt, _)| *salt == k.salt) {
        return SecretVec::new(kek.to_vec());
    }
    let mut kek = Key::default();
    let params = argon2::Params::new(k.m_cost_kib, k.t_cost, k.p_cost, Some(32)).unwrap();
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(PASSWORD.as_bytes(), &k.salt, kek.as_mut())
        .unwrap();
    let out = SecretVec::new(kek.to_vec());
    cache.push((k.salt, kek));
    out
}

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!("{DIR}/{name}.vault")).unwrap()
}

/// Opens through the password slot as `unlock` does, with the KEK cached, at `DEVICE`.
fn reopen(bytes: &[u8]) -> UnlockedVault {
    let locked = LockedVault::parse(bytes).unwrap();
    let file = VaultFile::parse(bytes).unwrap();
    let mut slots = file.header.slots.iter().filter_map(|s| s.as_key());
    let slot = slots.find(|s| s.kind == SlotKind::Password).unwrap();
    let mut v = locked.unlock_with_kek(slot.id, &kek(&file)).unwrap();
    v.set_device_id(DEVICE);
    v
}

fn open_v(name: &str) -> UnlockedVault {
    reopen(&fixture(name))
}

fn secret(s: &str) -> SecretString {
    SecretString::new(s.into())
}

fn at(t: Millis) -> String {
    format!("{:+}", i128::from(t) - i128::from(T0))
}

fn derived(rev: &Rev) -> bool {
    rev_bytes(rev)[6] >> 4 == 5
}

fn dr(rev: &Rev) -> char {
    if derived(rev) { 'D' } else { 'R' }
}

fn titled<'a>(v: &'a UnlockedVault, title: &str) -> &'a Item {
    let mut all = v.items_including_deleted();
    all.find(|i| i.title == title).unwrap()
}

/// The id of `LOGIN` and of its password field.
fn login(v: &UnlockedVault) -> (Uuid, Uuid) {
    let i = titled(v, LOGIN);
    (i.id, i.field("password").unwrap().id)
}

/// Every value id an item holds, in the order the dump writes them.
fn each_rev(item: &mut Item, f: &mut impl FnMut(&mut Rev)) {
    for field in &mut item.fields {
        field.rev.iter_mut().for_each(&mut *f);
        field.prior.iter_mut().for_each(|(r, _)| f(r));
    }
    for h in &mut item.history {
        h.rev.iter_mut().for_each(&mut *f);
    }
    item.removed_history_ids
        .iter_mut()
        .for_each(|m| f(&mut m.rev));
}

type Known = BTreeSet<[u8; 16]>;

fn known(vaults: &[&UnlockedVault]) -> Known {
    let mut out = Known::new();
    for item in vaults.iter().flat_map(|v| v.items_including_deleted()) {
        each_rev(&mut item.clone(), &mut |r| {
            out.insert(*rev_bytes(r));
        });
    }
    out
}

/// The dump hash with every random value id not in `known` replaced by its order of first
/// appearance (a random-looking id that names nothing), and how many there were.
fn masked(v: &UnlockedVault, known: &Known) -> String {
    let mut seen: Vec<[u8; 16]> = Vec::new();
    let mut mask = |r: &mut Rev| {
        let b = *rev_bytes(r);
        if derived(r) || known.contains(&b) {
            return;
        }
        let n = match seen.iter().position(|s| *s == b) {
            Some(n) => n,
            None => (seen.push(b), seen.len() - 1).1,
        };
        let mut m = [0xEE; 16];
        m[6] = 0x4E;
        m[14..].copy_from_slice(&u16::try_from(n).unwrap().to_be_bytes());
        *r = Rev::from_bytes(m);
    };
    let mut items: Vec<Item> = v.items_including_deleted().cloned().collect();
    items.iter_mut().for_each(|i| each_rev(i, &mut mask));
    let keys = OuterKeys::of_vault(v);
    let dump = dump_hash_with(v.header(), items.iter(), &keys);
    format!("{dump} new {}", seen.len())
}

/// The format 5 members of one item as literals: state, stamp and device byte, history
/// (field name, id kind, stamp), id markers, legacy stamps, each secret field's value id
/// kind, stamp and `prior`, the number of field removal markers.
fn facts(v: &UnlockedVault, title: &str) -> String {
    facts_of(v, titled(v, title).id)
}

/// [`facts`] of the item `id`.
fn facts_of(v: &UnlockedVault, id: Uuid) -> String {
    let i = v.get(id).unwrap();
    let owner = |f: Option<Uuid>| match f {
        None => "-".to_owned(),
        Some(id) => i.field_by_id(id).map_or("gone".into(), |f| f.name.clone()),
    };
    let pair = |r: &Rev, s: Millis| format!("{}{}", dr(r), at(s));
    let history: Vec<String> = (i.history.iter())
        .map(|h| {
            format!(
                "{} {}",
                owner(h.field_id),
                pair(h.rev.as_ref().unwrap(), h.replaced_at)
            )
        })
        .collect();
    let marks: Vec<String> = (i.removed_history_ids.iter())
        .map(|m| pair(&m.rev, m.removed_at))
        .collect();
    let legacy: Vec<String> = i.removed_history.iter().map(|s| at(*s)).collect();
    let fields: Vec<String> = (i.fields.iter().filter(|f| f.kind.is_sensitive()))
        .map(|f| {
            let prior: Vec<String> = f.prior.iter().map(|(r, s)| pair(r, *s)).collect();
            let own = pair(f.rev.as_ref().unwrap(), f.modified_at);
            format!("{} {own} [{}]", f.name, prior.join(","))
        })
        .collect();
    let state = match i.deleted_at {
        None => "live".to_owned(),
        Some(d) => format!("deleted {} trash {}", at(d), i.is_trashed()),
    };
    format!(
        "{state} m {} by {:02x}; history [{}]; markers [{}]; legacy [{}]; {}; removed_fields {}",
        at(i.modified_at),
        i.device_id.as_bytes()[0],
        history.join(", "),
        marks.join(","),
        legacy.join(","),
        fields.join("; "),
        i.removed_fields.len(),
    )
}

/// SHA-256 of each record plaintext of a saved vault, file order, under the spec AADs.
fn record_hashes(fx: &Fx, bytes: &[u8]) -> String {
    let file = VaultFile::parse(bytes).unwrap();
    let len = u32::from_be_bytes(bytes[6..10].try_into().unwrap()) as usize;
    let (plains, _) = fx.plains(&file, &bytes[10..10 + len]);
    let hashes: Vec<String> = plains.iter().map(|p| sha(p)).collect();
    hashes.join(" ")
}

fn merged(into: &str, from: &str) -> (UnlockedVault, MergeReport) {
    let mut v = open_v(into);
    let report = v.merge_from(&open_v(from)).unwrap();
    (v, report)
}

// ---------------------------------------------------------------------------------------
// Point 1 and 2: golden merges and the laws on these files.
// ---------------------------------------------------------------------------------------

/// The twins share vault id and key with `v5-history` (01 §9), so every pair merges; the
/// cached-KEK open is the password unlock; another vault is refused
/// with nothing changed.
#[test]
fn the_four_files_are_one_vault() {
    let tag = open_v(BASE).local_state_tag();
    for name in FOUR {
        let by_password = Fx::unlock(&fixture(name));
        assert!(by_password.local_state_tag() == tag, "{name}: one key");
        assert_eq!(
            dump_vault(&by_password),
            dump_vault(&open_v(name)),
            "{name}"
        );
    }
    let mut v = open_v(BASE);
    let other = Fx::unlock(&fixture("v5-basic"));
    let refused = v.merge_from(&other).err();
    assert!(refused == Some(VaultError::Malformed("vault_id mismatch".into())));
    assert_eq!(dump_vault(&v), dump_vault(&open_v(BASE)), "nothing changed");
}

/// Point 1: each unordered pair merged both ways: one state (pinned), the header and which
/// input it is, every record plaintext as saved, both reports. Point 2 on each result:
/// saved and reopened it is itself, and merged with either input or itself again nothing
/// changes (idempotence).
#[test]
fn golden_merges_of_every_pair_in_both_orders() {
    let mut g = goldens("golden_merges_of_every_pair_in_both_orders");
    let fx = Fx::load(BASE);
    let pairs = [
        (BASE, A),
        (BASE, B),
        (A, B),
        (HISTORY, BASE),
        (HISTORY, A),
        (HISTORY, B),
    ];
    for (x, y) in pairs {
        let (vx, rx) = merged(x, y);
        let (vy, ry) = merged(y, x);
        let label = format!("{}+{}", short(x), short(y));
        let dump = dump_vault(&vx);
        assert_eq!(dump, dump_vault(&vy), "{label}: the two orders");
        g.check(&format!("{label} dump"), &dump);
        g.check(&format!("{label} login"), &facts(&vx, LOGIN));
        let header = vx.header().to_bytes();
        let same = |n: &&&str| open_v(n).header().to_bytes() == header;
        let side: Vec<&str> = [x, y].iter().filter(same).map(|n| short(n)).collect();
        let header = format!("{} = {}", sha(&header), side.join(","));
        g.check(&format!("{label} header"), &header);
        let (sx, sy) = (vx.serialize(), vy.serialize());
        let records = record_hashes(&fx, &sx);
        assert_eq!(records, record_hashes(&fx, &sy), "{label}: records");
        g.check(&format!("{label} records"), &records);
        g.check(&format!("{}<-{}", short(x), short(y)), &format!("{rx:?}"));
        g.check(&format!("{}<-{}", short(y), short(x)), &format!("{ry:?}"));
        let again = reopen(&sx);
        assert_eq!(dump_vault(&again), dump, "{label}: saved and reopened");
        for other in [open_v(x), open_v(y), again] {
            let mut r = reopen(&sx);
            let report = r.merge_from(&other).unwrap();
            assert!(!report.changed(), "{label}: merged again");
            assert_eq!(dump_vault(&r), dump, "{label}: merged again");
        }
    }
}

/// Point 2: a merge with itself is the identity (every id `unchanged`), and on every
/// ordered triple of distinct files `(x ⊔ y) ⊔ z` holds what `x ⊔ (y ⊔ z)` holds.
#[test]
fn a_merge_with_itself_is_the_identity_and_three_files_merge_in_any_grouping() {
    for name in FOUR {
        let mut v = open_v(name);
        let before = dump_vault(&v);
        let report = v.merge_from(&open_v(name)).unwrap();
        let unchanged = v.items_including_deleted().count();
        assert_eq!(
            report,
            MergeReport {
                unchanged,
                ..MergeReport::default()
            },
            "{name}"
        );
        assert_eq!(dump_vault(&v), before, "{name}");
    }
    for x in FOUR {
        for y in FOUR.iter().filter(|y| **y != x) {
            for z in FOUR.iter().filter(|z| **z != x && *z != y) {
                let (mut left, _) = merged(x, y);
                left.merge_from(&open_v(z)).unwrap();
                let (yz, _) = merged(y, z);
                let mut right = open_v(x);
                right.merge_from(&yz).unwrap();
                let what = format!("({x} ⊔ {y}) ⊔ {z}");
                assert_eq!(dump_vault(&left), dump_vault(&right), "{what}");
            }
        }
    }
}

// ---------------------------------------------------------------------------------------
// Point 3: restore.
// ---------------------------------------------------------------------------------------

/// The restore rule of design §4 "Restore" (01 §9, 02): entries, id markers and legacy
/// stamps are the union of both copies and an entry keeps its id, so one deleted on either
/// side stays deleted although the other holds it. Checked on every item the restore wrote
/// from the backup. An entry is also gone when a legacy stamp of the result names its
/// history-form id (UUIDv5 of its field id, or the item id, over `"h" || stamp_be64 ||
/// value`, 01 §9; added 2026-12-22 for the restores of `ties_and_legacy_...`, where one copy
/// deleted the entry at 4).
fn union_rule(after: &UnlockedVault, ours: &UnlockedVault, backup: &UnlockedVault) {
    for item in after.items_including_deleted().filter(|i| i.has_content()) {
        let copies: Vec<&Item> = [ours, backup]
            .iter()
            .filter_map(|v| v.get(item.id))
            .collect();
        let revs = |list: Vec<&Rev>| -> Known { list.into_iter().map(|r| *rev_bytes(r)).collect() };
        let marks = revs(
            copies
                .iter()
                .flat_map(|c| &c.removed_history_ids)
                .map(|m| &m.rev)
                .collect(),
        );
        let held = revs(item.history.iter().filter_map(|h| h.rev.as_ref()).collect());
        let after_marks = revs(item.removed_history_ids.iter().map(|m| &m.rev).collect());
        assert!(marks.is_subset(&after_marks), "{}: markers", item.id);
        for c in &copies {
            let legacy = c.removed_history.iter();
            assert!(
                legacy.clone().all(|s| item.removed_history.contains(s)),
                "{}",
                item.id
            );
            for h in c.history.iter() {
                let b = *rev_bytes(h.rev.as_ref().unwrap());
                let stamp = h.replaced_at.to_be_bytes();
                let name = [&b"h"[..], &stamp, h.value.expose_secret().as_bytes()].concat();
                let form = *Uuid::new_v5(&h.field_id.unwrap_or(item.id), &name).as_bytes();
                let legacy = item.removed_history.contains(&h.replaced_at) && b == form;
                assert!(
                    held.contains(&b) != (marks.contains(&b) || legacy),
                    "{}: entry",
                    item.id
                );
            }
        }
    }
}

/// Point 3: restores between the twins both ways and from the common ancestor into each:
/// the state with fresh ids masked, the report, the facts of the login, the union rule,
/// and the spec's guarantee that the pre-restore file merged in changes nothing.
#[test]
fn golden_restores_between_the_twins() {
    let mut g = goldens("golden_restores_between_the_twins");
    for (into, backup) in [(A, B), (B, A), (A, BASE), (B, BASE)] {
        let label = format!("{}<={}", short(into), short(backup));
        let run = || {
            let mut v = open_v(into);
            let src = RestoreSource::SameKey;
            let report = v.restore_content_from(&open_v(backup), src, RESTORE_AT);
            (v, report.unwrap())
        };
        let ((v, report), (w, _)) = (run(), run());
        let k = known(&[&open_v(into), &open_v(backup)]);
        let dump = masked(&v, &k);
        assert_eq!(masked(&w, &k), dump, "{label}: deterministic");
        g.check(&format!("{label} dump"), &dump);
        g.check(&format!("{label} report"), &format!("{report:?}"));
        g.check(&format!("{label} login"), &facts(&v, LOGIN));
        union_rule(&v, &open_v(into), &open_v(backup));
        let saved = v.serialize();
        assert_eq!(masked(&reopen(&saved), &k), dump, "{label}: reopened");
        for input in [into, backup] {
            let mut r = reopen(&saved);
            let report = r.merge_from(&open_v(input)).unwrap();
            g.check(
                &format!("{label} then <-{}", short(input)),
                &format!("{report:?}"),
            );
        }
    }
}

// ---------------------------------------------------------------------------------------
// Point 4: the mutators on upgraded content.
// ---------------------------------------------------------------------------------------

fn mutate(case: &str, v: &mut UnlockedVault) {
    let (id, pass) = login(v);
    let item = v.get(id).unwrap();
    let of_pass = |h: &&vault_core::HistoryEntry| h.field_id == Some(pass);
    let revs: Vec<Rev> = item
        .history
        .iter()
        .filter(of_pass)
        .filter_map(|h| h.rev.clone())
        .collect();
    let at_302 = item.history.iter().find(|h| h.replaced_at == T0 + 302);
    let rev_302 = at_302.and_then(|h| h.rev.clone()).unwrap();
    match case {
        "set password" => v.set_field(id, pass, secret("set at 5"), NOW).unwrap(),
        "delete +302" => v.remove_history_entry_by_rev(id, &rev_302, NOW).unwrap(),
        "delete +303 by stamp" => v.remove_history_entry(id, T0 + 303, NOW).unwrap(),
        "delete password history" => {
            for rev in &revs {
                v.remove_history_entry_by_rev(id, rev, NOW).unwrap();
            }
        }
        "clear history" => v.clear_history(id, NOW).unwrap(),
        "remove password" => v.remove_field(id, pass, NOW).unwrap(),
        "trash" => v.delete(id, NOW).unwrap(),
        "trash and recover" => {
            v.delete(id, NOW).unwrap();
            v.recover(id, NOW + 1).unwrap();
        }
        "purge at +302" => assert_eq!(v.purge_tombstones_older_than(T0 + 302), 0),
        "delete +302 then purge" => {
            v.remove_history_entry_by_rev(id, &rev_302, NOW).unwrap();
            assert_eq!(v.purge_tombstones_older_than(NOW + 1), 1);
        }
        // What an edit form opened before the deletion writes back (review of the pins,
        // 2026-12-22, mutant M05): `update` keeps the vault's markers and legacy stamps,
        // whatever the closure leaves; the entry the copy carries comes back only as the
        // caller's, under a fresh random id.
        "delete +302 then a stale copy" => {
            let stale = v.get(id).unwrap().clone();
            v.remove_history_entry_by_rev(id, &rev_302, NOW).unwrap();
            v.update(id, NOW + 1, |i| {
                *i = stale;
                i.removed_history.clear();
            })
            .unwrap();
        }
        _ => unreachable!(),
    }
}

/// Point 4: on `v5-twin-base` (derived ids only, a legacy `removed_history` stamp, a field
/// removal marker) each mutator, at a fixed clock and device: the state with fresh ids
/// masked, computed twice, and the facts of the login. Every result is a fixpoint of a save.
#[test]
fn the_mutators_on_upgraded_content() {
    let mut g = goldens("the_mutators_on_upgraded_content");
    let cases = [
        "set password",
        "delete +302",
        "delete +303 by stamp",
        "delete password history",
        "clear history",
        "remove password",
        "trash",
        "trash and recover",
        "purge at +302",
        "delete +302 then purge",
        "delete +302 then a stale copy",
    ];
    let k = known(&[&open_v(BASE)]);
    g.check("base login", &facts(&open_v(BASE), LOGIN));
    for case in cases {
        let run = || {
            let mut v = open_v(BASE);
            mutate(case, &mut v);
            v
        };
        let (v, w) = (run(), run());
        let dump = masked(&v, &k);
        assert_eq!(masked(&w, &k), dump, "{case}: deterministic");
        assert_eq!(
            masked(&reopen(&v.serialize()), &k),
            dump,
            "{case}: reopened"
        );
        g.check(&format!("{case} dump"), &dump);
        let count = v.items_including_deleted().count();
        g.check(
            &format!("{case} login"),
            &format!("items {count}; {}", facts(&v, LOGIN)),
        );
    }
}

// ---------------------------------------------------------------------------------------
// Point 5: the caps, the clamps and the field-form marker rule.
// ---------------------------------------------------------------------------------------

/// The history cap (ten per field) and the lineage cap (32 pairs in `prior`), driven by
/// 35 password edits on the upgraded login: what each keeps at chosen steps, and the end
/// state with fresh ids masked.
#[test]
fn the_history_and_lineage_caps_on_upgraded_content() {
    let mut g = goldens("the_history_and_lineage_caps_on_upgraded_content");
    let run = || {
        let mut v = open_v(BASE);
        let (id, pass) = login(&v);
        let mut trail = Vec::new();
        for n in 1..=35u64 {
            v.set_field(id, pass, secret(&format!("edit {n}")), NOW + n)
                .unwrap();
            let item = v.get(id).unwrap();
            let f = item.field_by_id(pass).unwrap();
            let kept: Vec<&Rev> = (item.history.iter())
                .filter(|h| h.field_id == Some(pass))
                .filter_map(|h| h.rev.as_ref())
                .collect();
            let d = kept.iter().filter(|r| derived(r)).count();
            let p = f.prior.iter().filter(|(r, _)| derived(r)).count();
            if [1, 8, 9, 10, 32, 33, 34, 35].contains(&n) {
                let oldest = f.prior.last().map_or("-".into(), |(_, s)| at(*s));
                trail.push(format!(
                    "{n}: {} ({d} D) prior {} ({p} D) to {oldest}",
                    kept.len(),
                    f.prior.len()
                ));
            }
        }
        (v, trail.join("; "))
    };
    let ((v, trail), (w, again)) = (run(), run());
    let k = known(&[&open_v(BASE)]);
    assert!(
        trail == again && masked(&v, &k) == masked(&w, &k),
        "deterministic"
    );
    g.check("caps trail", &trail);
    g.check("caps dump", &masked(&v, &k));
    g.check("caps login", &facts(&v, LOGIN));
}

/// The id-marker cap of the merge (max(256, 10 x (secret fields + 1)), only markers neither
/// side holds): 260 entries written and deleted one by one at 5, then the ancestor merged
/// in. The oldest marker names the ancestor's current password, so it stays; the next four
/// go.
#[test]
fn the_marker_cap_on_upgraded_content() {
    let mut g = goldens("the_marker_cap_on_upgraded_content");
    let mut v = open_v(BASE);
    let (id, pass) = login(&v);
    for n in 0..260u64 {
        let t = NOW + 2 * n;
        v.set_field(id, pass, secret(&format!("gone {n}")), t)
            .unwrap();
        let entry = v
            .get(id)
            .unwrap()
            .history
            .iter()
            .find(|h| h.replaced_at == t);
        let rev = entry.and_then(|h| h.rev.clone()).unwrap();
        v.remove_history_entry_by_rev(id, &rev, t + 1).unwrap();
    }
    let k = known(&[&open_v(BASE)]);
    let markers = |v: &UnlockedVault| v.get(id).unwrap().removed_history_ids.len();
    assert_eq!(markers(&v), 260);
    let report = v.merge_from(&open_v(BASE)).unwrap();
    assert!(!v.merge_from(&open_v(BASE)).unwrap().changed(), "settled");
    let left = &v.get(id).unwrap().removed_history_ids;
    let oldest: Vec<String> = left
        .iter()
        .rev()
        .take(2)
        .map(|m| at(m.removed_at))
        .collect();
    let fact = format!(
        "{report:?}; {} markers, oldest {}",
        markers(&v),
        oldest.join(",")
    );
    g.check("marker cap", &fact);
    g.check("marker cap dump", &masked(&v, &k));
}

fn get_mut<'a>(map: &'a mut [(Value, Value)], key: &str) -> &'a mut Value {
    let found = map.iter_mut().find(|(k, _)| k.as_text() == Some(key));
    &mut found.unwrap().1
}

fn map_of(plain: &[u8]) -> Vec<(Value, Value)> {
    match ciborium::from_reader::<Value, _>(plain) {
        Ok(Value::Map(m)) => m,
        _ => panic!("payload is a map"),
    }
}

fn written(map: Vec<(Value, Value)>) -> Vec<u8> {
    cbor(&Value::Map(map))
}

fn seal(key: &[u8; 32], nonce: &[u8; 24], aad: &[u8], msg: &[u8]) -> Vec<u8> {
    let cipher = XChaCha20Poly1305::new_from_slice(key).unwrap();
    cipher
        .encrypt(XNonce::from_slice(nonce), Payload { msg, aad })
        .unwrap()
}

/// `fx`'s file with record `index` sealed over `plain` and the manifest's record hash
/// for it renewed: what a key holder could write. The nonce is a hash of the plaintext
/// (test bytes only, never a real file).
fn resealed(fx: &Fx, index: usize, plain: &[u8]) -> Vec<u8> {
    resealed_at(fx, index, plain, None)
}

/// [`resealed`] with the record and its manifest entry moved to `stamp` when one is given
/// (the item stamp is the record's, 01 §4, not a payload key).
fn resealed_at(fx: &Fx, index: usize, plain: &[u8], stamp: Option<Millis>) -> Vec<u8> {
    let (_, manifest) = fx.plains(&fx.file, fx.header_bytes());
    let mut file = fx.file.clone();
    let vault_id = file.header.vault_id;
    let r = &mut file.items[index];
    r.modified_at = stamp.unwrap_or(r.modified_at);
    r.nonce.copy_from_slice(&Sha256::digest(plain)[..24]);
    let aad = spec_item_aad(vault_id, r.id, r.modified_at, V5);
    r.ct = seal(&fx.item_key, &r.nonce, &aad, plain);
    let mut entries = format::decode_manifest_for(V5, &manifest).unwrap();
    let e = entries.iter_mut().find(|e| e.id == r.id).unwrap();
    e.record_hash = format::record_hash(V5, &r.nonce, &r.ct);
    e.modified_at = r.modified_at;
    let m = format::encode_manifest_entries(&entries);
    let n = u32::try_from(file.items.len()).unwrap();
    let aad = spec_manifest_aad(vault_id, n, fx.header_bytes(), &file.manifest.extras);
    file.manifest
        .nonce
        .copy_from_slice(&Sha256::digest(&m)[..24]);
    file.manifest.ct = seal(&fx.manifest_key, &file.manifest.nonce, &aad, &m);
    file.to_bytes()
}

/// The login record of `fx`: its index in the file and its decrypted plaintext.
fn login_record(fx: &Fx) -> (usize, Plain) {
    let id = login(&open_v(BASE)).0;
    let index = fx.file.items.iter().position(|r| r.id == id).unwrap();
    let (mut plains, _) = fx.plains(&fx.file, fx.header_bytes());
    (index, plains.swap_remove(index))
}

/// The stamp clamps of the read (01 §9: `replaced_at`, `prior` stamps and `removed_at`
/// to their item's or field's stamp), on twin A's login fed back with each at `u64::MAX`.
#[test]
fn the_stamp_clamps_on_upgraded_content() {
    let mut g = goldens("the_stamp_clamps_on_upgraded_content");
    let fx = Fx::load(A);
    let (index, plain) = login_record(&fx);
    let mut m = map_of(&plain);
    for key in ["history", "removed_history_ids"] {
        let list = get_mut(&mut m, key).as_array_mut().unwrap();
        let stamp = if key == "history" {
            "replaced_at"
        } else {
            "removed_at"
        };
        *get_mut(list[0].as_map_mut().unwrap(), stamp) = Value::from(u64::MAX);
    }
    for f in get_mut(&mut m, "fields").as_array_mut().unwrap() {
        let f = f.as_map_mut().unwrap();
        if let Some((_, Value::Array(prior))) =
            f.iter_mut().find(|(k, _)| k.as_text() == Some("prior"))
        {
            prior[0].as_array_mut().unwrap()[1] = Value::from(u64::MAX);
        }
    }
    let r = &fx.file.items[index];
    let item = format::decode_item_plain(&written(m), r.id, r.modified_at, V5).unwrap();
    let pass = item.field("password").unwrap();
    assert!(
        item.history
            .iter()
            .all(|h| h.replaced_at <= item.modified_at)
    );
    assert!(
        item.removed_history_ids
            .iter()
            .all(|m| m.removed_at <= item.modified_at)
    );
    assert!(pass.prior.iter().all(|(_, s)| *s <= pass.modified_at));
    let header = fx.file.header.clone();
    let fact = format!(
        "{} {}",
        dump_hash(&header, [&item].into_iter()),
        at(pass.prior[0].1)
    );
    g.check("clamps", &fact);
    let stored = format::decode_item_plain(&plain, r.id, r.modified_at, V5).unwrap();
    assert!(dump_hash(&header, [&item].into_iter()) != dump_hash(&header, [&stored].into_iter()));
}

/// The rule of 2026-12-19 (01 §9: a derived entry whose value's field-form id is marked is
/// dropped). Twin A deleted the entry of `+302` (a marker on its own id and one on the field
/// form of its value). Twin B is resealed holding that value under the history-form id of
/// ANOTHER stamp, as a device that replaced it before its own upgrade would: B's read keeps
/// it, A's read drops it, and the merge in either order leaves no entry of that value. The
/// same entry under a random id is out of the rule and comes back.
#[test]
fn the_field_form_marker_rule_on_upgraded_content() {
    let mut g = goldens("the_field_form_marker_rule_on_upgraded_content");
    let fx = Fx::load(B);
    let (index, plain) = login_record(&fx);
    let (id, pass) = login(&open_v(B));
    let base = open_v(BASE);
    let gone = base
        .get(id)
        .unwrap()
        .history
        .iter()
        .find(|h| h.replaced_at == T0 + 302);
    let value = gone.unwrap().value.clone();
    let holding = |v: &UnlockedVault| {
        let history = &v.get(id).unwrap().history;
        let same = |h: &&vault_core::HistoryEntry| h.value.expose_secret() == value.expose_secret();
        history.iter().filter(same).count()
    };
    let stamp = T0 + 305;
    let history_form = {
        let name = [
            &b"h"[..],
            &stamp.to_be_bytes(),
            value.expose_secret().as_bytes(),
        ]
        .concat();
        Uuid::new_v5(&pass, &name).as_bytes().to_vec()
    };
    let mut random = [0x3C; 16];
    random[6] = 0x4C;
    let mut outcomes = Vec::new();
    for rev in [history_form, random.to_vec()] {
        let mut m = map_of(&plain);
        let list = get_mut(&mut m, "history").as_array_mut().unwrap();
        let entry = list.iter_mut().filter_map(Value::as_map_mut).find(|e| {
            e.iter()
                .any(|(k, v)| k.as_text() == Some("replaced_at") && *v == Value::from(T0 + 302))
        });
        let entry = entry.unwrap();
        *get_mut(entry, "replaced_at") = Value::from(stamp);
        *get_mut(entry, "rev") = Value::Bytes(rev);
        let b = reopen(&resealed(&fx, index, &written(m)));
        assert_eq!(holding(&b), 1, "B's read keeps it");
        let (mut ab, mut ba) = (open_v(A), reopen(&b.serialize()));
        let reports = (
            ab.merge_from(&b).unwrap(),
            ba.merge_from(&open_v(A)).unwrap(),
        );
        assert_eq!(dump_vault(&ab), dump_vault(&ba), "both orders");
        outcomes.push(format!("{} {:?}", holding(&ab), reports));
    }
    assert!(
        outcomes[0].starts_with("0 ") && outcomes[1].starts_with("1 "),
        "rule"
    );
    g.check("field form", &outcomes.join("; "));
    // The read: A's login with that entry fed in drops it.
    let fa = Fx::load(A);
    let (index, plain) = login_record(&fa);
    let mut m = map_of(&plain);
    let list = get_mut(&mut m, "history").as_array_mut().unwrap();
    let mut injected = list[0].as_map().unwrap().clone();
    *get_mut(&mut injected, "replaced_at") = Value::from(stamp);
    *get_mut(&mut injected, "value") = Value::Text(value.expose_secret().clone());
    *get_mut(&mut injected, "field_id") = Value::Bytes(pass.as_bytes().to_vec());
    let name = [
        &b"h"[..],
        &stamp.to_be_bytes(),
        value.expose_secret().as_bytes(),
    ]
    .concat();
    *get_mut(&mut injected, "rev") = Value::Bytes(Uuid::new_v5(&pass, &name).as_bytes().to_vec());
    list.push(Value::Map(injected));
    let r = &fa.file.items[index];
    let item = format::decode_item_plain(&written(m), r.id, r.modified_at, V5).unwrap();
    let stored = format::decode_item_plain(&plain, r.id, r.modified_at, V5).unwrap();
    let h = &fa.file.header;
    assert_eq!(
        dump_hash(h, [&item].into_iter()),
        dump_hash(h, [&stored].into_iter()),
        "read"
    );
}

/// Two pasts at format 4 that the fixtures do not hold, made by resealing the base's login
/// as a key holder could (what two devices that diverged at 4 and upgraded apart carry):
///
/// - `tie`: the password set at 4 to another value in the same millisecond (`+303`, so a
///   derived id of its own) and the title edited at the same stamp: the field goes to the
///   greater `rev`, the title to the greater bytes, the item to the greater payload bytes,
///   the dropped value is recorded at its own stamp (sensitivity flip of 2026-12-22: no
///   other pin saw the tie-breaks);
/// - `legacy`: the entry of `+302` deleted at 4 (gone, and a second legacy stamp): the
///   union of the legacy lists removes the base's copy of the entry (sensitivity flip of
///   2026-12-22: every fixture holds the same legacy list);
/// - `ordinary` (review of the pins, 2026-12-22, mutant M07): the password set at 4 on
///   another device at `+308` by an ordinary edit, then upgraded: the new value under its
///   field-form id, the old one an entry under the history-form id of `+308`. The base
///   still holds the old value as its current one; that losing copy is not recorded a
///   second time, as the history already holds its value, so the other copy is taken as it
///   is.
///
/// Both orders give one state; which side's value, title and payload won is pinned. Then
/// each restores from the other (review of the pins, 2026-12-22, mutant M09): the union
/// rule (legacy stamps of both copies kept) and the result, fresh ids masked.
#[test]
fn ties_and_legacy_stamps_from_two_pasts_at_format_4() {
    let mut g = goldens("ties_and_legacy_stamps_from_two_pasts_at_format_4");
    let fx = Fx::load(BASE);
    let (index, plain) = login_record(&fx);
    let (id, pass) = login(&open_v(BASE));
    let old = open_v(BASE)
        .get(id)
        .unwrap()
        .field_by_id(pass)
        .unwrap()
        .value
        .clone();
    let text = |s: &str| Value::Text(s.into());
    let bytes = |u: Uuid| Value::Bytes(u.as_bytes().to_vec());
    for case in ["tie", "legacy", "ordinary"] {
        let mut m = map_of(&plain);
        let mut stamp = None;
        let pass_field = |m: &mut Vec<(Value, Value)>| -> Vec<(Value, Value)> {
            let fields = get_mut(m, "fields").as_array().unwrap();
            let f = fields.iter().filter_map(Value::as_map);
            f.into_iter()
                .find(|f| f.iter().any(|e| e.1 == bytes(pass)))
                .unwrap()
                .clone()
        };
        let set_pass = |m: &mut Vec<(Value, Value)>, f: Vec<(Value, Value)>| {
            let fields = get_mut(m, "fields").as_array_mut().unwrap();
            let at = fields.iter().position(|x| {
                x.as_map()
                    .is_some_and(|x| x.iter().any(|e| e.1 == bytes(pass)))
            });
            fields[at.unwrap()] = Value::Map(f);
        };
        if case == "tie" {
            *get_mut(&mut m, "title") = Value::Text("Shared login, other title".into());
            let mut f = pass_field(&mut m);
            let value = "other value at the same stamp";
            let rev = Uuid::new_v5(&pass, &[b"v", value.as_bytes()].concat());
            *get_mut(&mut f, "value") = Value::Text(value.into());
            *get_mut(&mut f, "rev") = bytes(rev);
            set_pass(&mut m, f);
        } else if case == "legacy" {
            let at = |e: &Value| {
                e.as_map()
                    .is_some_and(|e| e.iter().any(|x| x.1 == Value::from(T0 + 302)))
            };
            get_mut(&mut m, "history")
                .as_array_mut()
                .unwrap()
                .retain(|e| !at(e));
            let legacy = get_mut(&mut m, "removed_history").as_array_mut().unwrap();
            legacy.push(Value::from(T0 + 302));
        } else {
            let t = T0 + 308;
            stamp = Some(t);
            *get_mut(&mut m, "device_id") = Value::Bytes(vec![0x7C; 16]);
            let mut f = pass_field(&mut m);
            let value = "set at 4 on the other device";
            let rev = Uuid::new_v5(&pass, &[b"v", value.as_bytes()].concat());
            *get_mut(&mut f, "value") = Value::Text(value.into());
            *get_mut(&mut f, "rev") = bytes(rev);
            *get_mut(&mut f, "modified_at") = Value::from(t);
            set_pass(&mut m, f);
            let old = old.expose_secret();
            let name = [&b"h"[..], &t.to_be_bytes(), old.as_bytes()].concat();
            let entry = Value::Map(vec![
                (text("rev"), bytes(Uuid::new_v5(&pass, &name))),
                (text("value"), text(old)),
                (text("field_id"), bytes(pass)),
                (text("replaced_at"), Value::from(t)),
            ]);
            get_mut(&mut m, "history")
                .as_array_mut()
                .unwrap()
                .push(entry);
        }
        let other = resealed_at(&fx, index, &written(m), stamp);
        let (mut x, mut y) = (open_v(BASE), reopen(&other));
        let theirs = reopen(&other);
        let reports = (
            x.merge_from(&theirs).unwrap(),
            y.merge_from(&open_v(BASE)).unwrap(),
        );
        assert_eq!(dump_vault(&x), dump_vault(&y), "{case}: both orders");
        let (merged, base) = (x.get(id).unwrap(), open_v(BASE));
        let side = |pick: &dyn Fn(&Item) -> String| match pick(merged) {
            v if v == pick(base.get(id).unwrap()) => "base",
            v if v == pick(theirs.get(id).unwrap()) => case,
            _ => "neither",
        };
        let value = |i: &Item| i.field_by_id(pass).unwrap().value.expose_secret().clone();
        let winners = format!(
            "value {} title {} device {:02x}",
            side(&value),
            side(&|i: &Item| i.title.clone()),
            merged.device_id.as_bytes()[0],
        );
        if case == "ordinary" {
            let held = merged.history.iter().map(|h| h.value.expose_secret());
            let copies = held.filter(|v| *v == old.expose_secret()).count();
            assert_eq!(copies, 1, "the old value once");
        }
        g.check(&format!("{case} merge"), &format!("{winners}; {reports:?}"));
        g.check(&format!("{case} login"), &facts(&x, &merged.title));
        g.check(&format!("{case} dump"), &dump_vault(&x));
        for (into, backup, dir) in [
            (fixture(BASE), other.clone(), format!("base<={case}")),
            (other.clone(), fixture(BASE), format!("{case}<=base")),
        ] {
            let run = || {
                let mut v = reopen(&into);
                let src = RestoreSource::SameKey;
                let report = v.restore_content_from(&reopen(&backup), src, RESTORE_AT);
                (v, report.unwrap())
            };
            let ((v, report), (w, _)) = (run(), run());
            let k = known(&[&reopen(&into), &reopen(&backup)]);
            let dump = masked(&v, &k);
            assert_eq!(masked(&w, &k), dump, "{dir}: deterministic");
            union_rule(&v, &reopen(&into), &reopen(&backup));
            g.check(
                &format!("{case} restore {dir}"),
                &format!("{}; {report:?}", facts_of(&v, id)),
            );
            g.check(&format!("{case} restore {dir} dump"), &dump);
        }
    }
}

// ---------------------------------------------------------------------------------------
// Review of the pins (2026-12-22): live format 5 code next to the version gates the removal
// of formats 1 to 4 edits, each pin shown to fail with the reviewer's mutant applied.
// ---------------------------------------------------------------------------------------

/// Mutant M06 (`lineage::deletion_marks`): `v5-history`'s login holds a derived entry
/// WITHOUT `field_id` (written before field ids existed, upgraded). Deleting it at 5 marks
/// its own id and the field form of its value under each live password or PIN field that
/// does not hold that value (two here): three markers. The copy that still holds the entry
/// merged back in either order changes nothing of that.
#[test]
fn a_derived_entry_without_a_field_marks_every_free_secret_field() {
    let mut g = goldens("a_derived_entry_without_a_field_marks_every_free_secret_field");
    let title = "Rotated login";
    let id = titled(&open_v(HISTORY), title).id;
    g.check("read", &facts(&open_v(HISTORY), title));
    let run = || {
        let mut v = open_v(HISTORY);
        let item = v.get(id).unwrap();
        let bare = item.history.iter().filter(|h| h.field_id.is_none());
        let bare: Vec<Rev> = bare.filter_map(|h| h.rev.clone()).collect();
        let derived_bare: Vec<&Rev> = bare.iter().filter(|r| derived(r)).collect();
        assert_eq!(derived_bare.len(), 1, "one derived entry without a field");
        let rev = derived_bare[0].clone();
        v.remove_history_entry_by_rev(id, &rev, NOW).unwrap();
        v
    };
    let (v, w) = (run(), run());
    let k = known(&[&open_v(HISTORY)]);
    assert_eq!(masked(&v, &k), masked(&w, &k), "deterministic");
    assert_eq!(
        masked(&reopen(&v.serialize()), &k),
        masked(&v, &k),
        "reopened"
    );
    g.check("deleted", &facts(&v, title));
    g.check("deleted dump", &masked(&v, &k));
    let saved = v.serialize();
    let (mut x, mut y) = (reopen(&saved), open_v(HISTORY));
    let reports = (
        x.merge_from(&open_v(HISTORY)).unwrap(),
        y.merge_from(&reopen(&saved)).unwrap(),
    );
    assert_eq!(dump_vault(&x), dump_vault(&y), "both orders");
    g.check("merged back", &format!("{}; {reports:?}", facts(&x, title)));
}

/// The per-attribute stamps of `item`, relative to `T0`, `-` for unset.
fn attr_stamps(i: &Item) -> String {
    let s = |x: Option<Millis>| x.map_or("-".to_owned(), at);
    format!(
        "m {} T {} F {} G {} I {}",
        at(i.modified_at),
        s(i.title_modified_at),
        s(i.favorite_modified_at),
        s(i.tags_modified_at),
        s(i.icon_modified_at)
    )
}

/// The index, plaintext and id of the record of the item titled `title` in fixture `name`.
fn record_of(fx: &Fx, name: &str, title: &str) -> (usize, Plain, Uuid) {
    let id = titled(&open_v(name), title).id;
    let index = fx.file.items.iter().position(|r| r.id == id).unwrap();
    let (mut plains, _) = fx.plains(&fx.file, fx.header_bytes());
    (index, plains.swap_remove(index), id)
}

/// Mutant M12 (`five::raise`): `v5-from-v1-basic`'s items carry no per-attribute stamps
/// (written before 2026-10-31). A copy resealed with `favorite` flipped at the same item
/// stamp is a tie the merge restamps one past it: each unset attribute stamp is pinned at
/// the stamp the item had first (01 §4), in both orders. A write pins them the same way.
#[test]
fn unset_attribute_stamps_are_pinned_when_a_merge_restamps() {
    let mut g = goldens("unset_attribute_stamps_are_pinned_when_a_merge_restamps");
    let name = "v5-from-v1-basic";
    let fx = Fx::load(name);
    let (index, plain, id) = record_of(&fx, name, "GitHub");
    g.check("stored", &attr_stamps(open_v(name).get(id).unwrap()));
    let mut m = map_of(&plain);
    *get_mut(&mut m, "favorite") = Value::Bool(true);
    let other = resealed(&fx, index, &written(m));
    let (mut x, mut y) = (open_v(name), reopen(&other));
    let reports = (
        x.merge_from(&reopen(&other)).unwrap(),
        y.merge_from(&open_v(name)).unwrap(),
    );
    assert_eq!(dump_vault(&x), dump_vault(&y), "both orders");
    let merged = x.get(id).unwrap();
    let fact = format!("{} favorite {}", attr_stamps(merged), merged.favorite);
    g.check("merge", &format!("{fact}; {reports:?}"));
    g.check("merge dump", &dump_vault(&x));
    let mut w = open_v(name);
    let pass = w.get(id).unwrap().field("password").unwrap().id;
    w.set_field(id, pass, secret("set at 5"), NOW).unwrap();
    g.check("set_field", &attr_stamps(w.get(id).unwrap()));
    let mut t = open_v(name);
    t.update(id, NOW, |i| i.title = "GitHub, renamed".into())
        .unwrap();
    g.check("update title", &attr_stamps(t.get(id).unwrap()));
}

/// Mutants M03 (`peer_keys_bound` in `merge_from_5`) and M14 (`backup_keys_bound` in the
/// restore): `v5-from-v4-meta`'s one record carries a record-level key (01 §4, bound by the
/// manifest). A copy resealed with another value under that key (manifest digest renewed)
/// merged both ways, then restored both ways: whose keys each saved file carries, the
/// reports, and the dump (which holds the keys).
#[test]
fn record_level_keys_through_a_merge_and_a_restore_at_5() {
    let mut g = goldens("record_level_keys_through_a_merge_and_a_restore_at_5");
    let name = "v5-from-v4-meta";
    let fx = Fx::load(name);
    let (_, manifest) = fx.plains(&fx.file, fx.header_bytes());
    let mut file = fx.file.clone();
    assert_eq!(file.items.len(), 1);
    let keys_of = |bytes: &[u8]| {
        let f = VaultFile::parse(bytes).unwrap();
        sha(&cbor(&Value::Map(f.items[0].extras.clone())))
    };
    for (_, v) in file.items[0].extras.iter_mut() {
        *v = Value::Text("another record-level value".into());
    }
    let mut entries = format::decode_manifest_for(V5, &manifest).unwrap();
    entries[0].extras_digest = format::item_record_digest(V5, &file.items[0].extras);
    let plain = format::encode_manifest_entries(&entries);
    let n = u32::try_from(file.items.len()).unwrap();
    let vault_id = file.header.vault_id;
    let aad = spec_manifest_aad(vault_id, n, fx.header_bytes(), &file.manifest.extras);
    file.manifest
        .nonce
        .copy_from_slice(&Sha256::digest(&plain)[..24]);
    file.manifest.ct = seal(&fx.manifest_key, &file.manifest.nonce, &aad, &plain);
    let other = file.to_bytes();
    let (stored, theirs) = (keys_of(&fixture(name)), keys_of(&other));
    assert!(stored != theirs);
    let side = |bytes: &[u8]| match keys_of(bytes) {
        k if k == stored => "stored",
        k if k == theirs => "other",
        _ => "neither",
    };
    let (mut x, mut y) = (open_v(name), reopen(&other));
    let reports = (
        x.merge_from(&reopen(&other)).unwrap(),
        y.merge_from(&open_v(name)).unwrap(),
    );
    assert_eq!(dump_vault(&x), dump_vault(&y), "both orders");
    let (sx, sy) = (x.serialize(), y.serialize());
    let fact = format!("keys {} / {}; {reports:?}", side(&sx), side(&sy));
    g.check("merge", &fact);
    g.check("merge dump", &dump_vault(&x));
    for (label, into, backup) in [
        ("stored<=other", fixture(name), other.clone()),
        ("other<=stored", other.clone(), fixture(name)),
    ] {
        let mut v = reopen(&into);
        let src = RestoreSource::SameKey;
        let report = v
            .restore_content_from(&reopen(&backup), src, RESTORE_AT)
            .unwrap();
        g.check(label, &format!("keys {}; {report:?}", side(&v.serialize())));
    }
}

/// Mutant M17 (`remove_field` at 5 normalises): twelve password edits, then both secret
/// fields removed. Their entries then belong to no live field and share one group of ten
/// with the entries that name none (design §4, §8): eleven, cut to ten at once, in memory
/// as after a save. The other order of removal too.
#[test]
fn removed_fields_leave_their_entries_to_one_group_of_ten() {
    let mut g = goldens("removed_fields_leave_their_entries_to_one_group_of_ten");
    let (id, pass) = login(&open_v(BASE));
    let pin_id = titled(&open_v(BASE), LOGIN).field("pin").unwrap().id;
    let count = |v: &UnlockedVault| v.get(id).unwrap().history.len();
    let groups = |v: &UnlockedVault| {
        let i = v.get(id).unwrap();
        let live: Vec<Uuid> = i.fields.iter().map(|f| f.id).collect();
        let dead = i
            .history
            .iter()
            .filter(|h| h.field_id.is_some_and(|f| !live.contains(&f)));
        let none = i.history.iter().filter(|h| h.field_id.is_none()).count();
        let total = i.history.len();
        format!(
            "fields {} dead-field entries {} id-less {none} total {total}",
            live.len(),
            dead.count()
        )
    };
    let k = known(&[&open_v(BASE)]);
    for (case, first, second) in [
        ("password first", pass, pin_id),
        ("pin first", pin_id, pass),
    ] {
        let run = || {
            let mut v = open_v(BASE);
            for n in 1..=12u64 {
                v.set_field(id, pass, secret(&format!("edit {n}")), NOW + n)
                    .unwrap();
            }
            let mut trail = vec![count(&v)];
            v.remove_field(id, first, NOW + 20).unwrap();
            trail.push(count(&v));
            v.remove_field(id, second, NOW + 21).unwrap();
            trail.push(count(&v));
            (v, trail)
        };
        let ((v, trail), (w, _)) = (run(), run());
        assert_eq!(masked(&v, &k), masked(&w, &k), "{case}: deterministic");
        assert_eq!(trail.last(), Some(&10), "{case}: cut in memory");
        let saved = count(&reopen(&v.serialize()));
        let again = count(&reopen(&reopen(&v.serialize()).serialize()));
        let fact = format!("history {trail:?} in memory, {saved} after a save, {again} after two");
        g.check(&format!("{case} trail"), &fact);
        g.check(&format!("{case} groups"), &groups(&v));
        g.check(&format!("{case} login"), &facts(&v, LOGIN));
        g.check(&format!("{case} dump"), &masked(&v, &k));
        assert_eq!(
            masked(&reopen(&v.serialize()), &k),
            masked(&v, &k),
            "{case}: reopened"
        );
    }
}

/// The `named` exemption of `five::cap_markers` (RULE 2026-12-19, second half): the base's
/// entry of `+302` deleted at 5 first (its history-form id and the field form of its value,
/// both at `NOW`), then 260 entries written and deleted, then the base merged in. The base
/// holds the entry under its history-form id (a `held` marker) and its value as a DERIVED
/// entry of the field, which only the field-form marker names: it stays although it is
/// among the oldest, and the cap takes six markers of the later entries instead.
#[test]
fn the_marker_cap_keeps_a_field_form_marker_the_other_side_still_needs() {
    let mut g = goldens("the_marker_cap_keeps_a_field_form_marker_the_other_side_still_needs");
    let mut v = open_v(BASE);
    let (id, pass) = login(&v);
    let item = v.get(id).unwrap();
    let gone = item
        .history
        .iter()
        .find(|h| h.replaced_at == T0 + 302)
        .unwrap();
    let (rev_302, value_302) = (gone.rev.clone().unwrap(), gone.value.clone());
    let name = [&b"v"[..], value_302.expose_secret().as_bytes()].concat();
    let field_form = *Uuid::new_v5(&pass, &name).as_bytes();
    v.remove_history_entry_by_rev(id, &rev_302, NOW).unwrap();
    for n in 0..260u64 {
        let t = NOW + 1 + 2 * n;
        v.set_field(id, pass, secret(&format!("gone {n}")), t)
            .unwrap();
        let entry = v
            .get(id)
            .unwrap()
            .history
            .iter()
            .find(|h| h.replaced_at == t);
        let rev = entry.and_then(|h| h.rev.clone()).unwrap();
        v.remove_history_entry_by_rev(id, &rev, t + 1).unwrap();
    }
    let markers = |v: &UnlockedVault| v.get(id).unwrap().removed_history_ids.clone();
    assert_eq!(markers(&v).len(), 262);
    let has =
        |v: &UnlockedVault, rev: [u8; 16]| markers(v).iter().any(|m| *rev_bytes(&m.rev) == rev);
    assert!(has(&v, field_form) && has(&v, *rev_bytes(&rev_302)));
    let k = known(&[&open_v(BASE)]);
    let report = v.merge_from(&open_v(BASE)).unwrap();
    assert!(!v.merge_from(&open_v(BASE)).unwrap().changed(), "settled");
    assert!(has(&v, field_form), "the field-form marker of +302 stays");
    let left = markers(&v);
    let d = left.iter().filter(|m| derived(&m.rev)).count();
    let oldest: Vec<String> = left
        .iter()
        .rev()
        .take(4)
        .map(|m| format!("{}{}", dr(&m.rev), at(m.removed_at)))
        .collect();
    let fact = format!(
        "{report:?}; {} markers ({d} D), oldest {}",
        left.len(),
        oldest.join(",")
    );
    g.check("cap", &fact);
    g.check("cap dump", &masked(&v, &k));
}

/// Key adoption in `merge_from_5` (`five.rs`: the peer's header is taken with the vault key
/// its slots wrap): all four merge fixtures share one key at epoch 0, so the peer is the
/// base rotated through the public API (a fresh vault key, epoch 1, the same password).
/// Merged into the base, the base takes header and key together: its save opens with the
/// password and holds the rotated key; merged the other way nothing moves.
#[test]
fn a_merge_takes_a_later_epoch_with_its_key() {
    let mut rotated = open_v(BASE);
    rotated.rotate_vault_key(&secret(PASSWORD), NOW).unwrap();
    let peer = rotated.serialize();
    let new_tag = reopen(&peer).local_state_tag();
    let old_tag = open_v(BASE).local_state_tag();
    assert!(new_tag != old_tag, "another key");
    assert_eq!(
        (
            open_v(BASE).header().key_epoch,
            reopen(&peer).header().key_epoch
        ),
        (0, 1)
    );
    let mut x = open_v(BASE);
    let report = x.merge_from(&reopen(&peer)).unwrap();
    let unchanged = x.items_including_deleted().count();
    let expected = MergeReport {
        unchanged,
        header_updated: true,
        ..MergeReport::default()
    };
    assert_eq!(report, expected);
    assert!(
        x.local_state_tag() == new_tag,
        "the key came with the header"
    );
    assert!(x.header().to_bytes() == reopen(&peer).header().to_bytes());
    let saved = reopen(&x.serialize());
    assert!(
        saved.local_state_tag() == new_tag,
        "the save opens under the new key"
    );
    assert_eq!(
        dump_vault(&saved),
        dump_vault(&reopen(&peer)),
        "the rotated vault"
    );
    let mut y = reopen(&peer);
    let report = y.merge_from(&open_v(BASE)).unwrap();
    assert!(!report.changed(), "the older epoch moves nothing");
    assert!(y.local_state_tag() == new_tag);
    assert_eq!(dump_vault(&y), dump_vault(&reopen(&peer)));
}

/// The gate of `prepare_insert` (`vault.rs`, security review 2026-12-18): at 5 an id the
/// vault holds, live or a tombstone, is refused by `try_insert` and by
/// `serialized_len_with` (also when a list names one new id twice), with nothing changed;
/// `insert` panics.
#[test]
fn an_insert_over_a_held_id_is_refused_at_5() {
    let mut v = open_v(BASE);
    let before = dump_vault(&v);
    let refusal = |id: Uuid| {
        let what = "is already in the vault; change it through update";
        VaultError::Malformed(format!("item {id} {what}"))
    };
    let tombstone = v.items_including_deleted().find(|i| i.is_deleted());
    let tombstone = tombstone.expect("the base holds a tombstone").clone();
    let live = titled(&v, LOGIN).clone();
    for held in [live, tombstone] {
        let id = held.id;
        assert_eq!(v.try_insert(held.clone(), NOW), Err(refusal(id)));
        assert_eq!(
            v.serialized_len_with(std::slice::from_ref(&held), NOW),
            Err(refusal(id))
        );
        assert_eq!(dump_vault(&v), before, "nothing changed");
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            open_v(BASE).insert(held.clone(), NOW);
        }));
        assert!(panicked.is_err(), "insert panics");
    }
    let fresh = Item::new("fresh", DEVICE, NOW);
    let len = v
        .serialized_len_with(std::slice::from_ref(&fresh), NOW)
        .unwrap();
    let twice = [fresh.clone(), fresh.clone()];
    assert_eq!(v.serialized_len_with(&twice, NOW), Err(refusal(fresh.id)));
    v.try_insert(fresh, NOW).unwrap();
    assert_eq!(v.serialize().len(), len);
}
