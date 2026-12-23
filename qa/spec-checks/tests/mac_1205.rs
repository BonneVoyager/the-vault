//! `UnlockedVault::local_state_mac` / `verify_local_state_mac` (02, security review 2026-12-04):
//! HMAC-SHA256 under `HKDF-SHA256(vault_key, salt = vault_id, info = "vault/local-state-mac/v1")`.
//! Written from the statement; the independent computation uses the ledger's own HKDF and `hmac`.
use hmac::{Hmac, Mac};
use sha2::Sha256;
use spec_checks::*;
use uuid::Uuid;
use vault_core::*;

const FPW: &str = FIXTURE_PW;

fn independent(vault_key: &[u8], vault_id: &[u8], msg: &[u8]) -> [u8; 32] {
    let k = indep::hkdf(vault_key, vault_id, "vault/local-state-mac/v1");
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&k).unwrap();
    m.update(msg);
    m.finalize().into_bytes().into()
}
fn open(name: &str) -> (UnlockedVault, indep::Opened) {
    let b = fixture(name);
    let o = indep::open_file(&b, FPW);
    let v = LockedVault::parse(&b).unwrap().unlock(&pw(FPW)).unwrap();
    (v, o)
}

/// The MAC is the specified HMAC (all fixtures' current key), deterministic, and verify accepts
/// what compute returned, including for the empty message and a long one.
#[test]
fn mac_01_matches_the_spec_and_verifies() {
    // 2026-12-23 (package 4g): rows at 5.
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 1, 3 and 4 removed.
    for name in ["v5-basic.vault", "v5-from-v4-epoch.vault"] {
        let (v, o) = open(name);
        for msg in [&b""[..], b"x", b"local state", &[0xa5u8; 5000][..]] {
            let m = v.local_state_mac(msg);
            assert_eq!(
                m,
                independent(&o.vault_key, &o.vault_id, msg),
                "{name}: MAC differs from HMAC-SHA256 under the specified HKDF key"
            );
            assert_eq!(m, v.local_state_mac(msg), "{name}: not deterministic");
            assert!(
                v.verify_local_state_mac(msg, &m),
                "{name}: own MAC rejected"
            );
        }
    }
}

/// The MAC differs across vault keys (two vaults, same password and message) and changes after a
/// key rotation of the same vault; the old MAC no longer verifies, the new one does.
#[test]
fn mac_03_differs_across_keys_and_changes_after_rotation() {
    let dev = Uuid::new_v4();
    let a = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), dev);
    let mut b = UnlockedVault::create(&pw(FPW), KdfParams::for_tests(), dev);
    let msg = b"same message";
    let ma = a.local_state_mac(msg);
    let mb = b.local_state_mac(msg);
    assert_ne!(ma, mb, "two vaults produce the same MAC");
    assert!(
        !b.verify_local_state_mac(msg, &ma),
        "another vault's MAC verified"
    );
    b.rotate_vault_key(&pw(FPW), 9_000).unwrap();
    let mb2 = b.local_state_mac(msg);
    assert_ne!(mb, mb2, "the MAC did not change after a key rotation");
    assert!(
        !b.verify_local_state_mac(msg, &mb),
        "pre-rotation MAC still verifies"
    );
    assert!(b.verify_local_state_mac(msg, &mb2));
    // the same key after serialize + unlock gives the same MAC (the MAC is under the key, not the session)
    let again = LockedVault::parse(&b.serialize())
        .unwrap()
        .unlock(&pw(FPW))
        .unwrap();
    assert_eq!(
        again.local_state_mac(msg),
        mb2,
        "MAC not stable across unlock"
    );
}

/// 2026-12-23 (removal of formats 1 to 4, package 4g): mac_02 on a fixture at 5 (it ran on
/// `v4-basic.vault`). Verify rejects a changed message, any one-bit change of the MAC, and a MAC
/// of the wrong length.
#[test]
fn mac_02_verify_rejects_changes_and_wrong_lengths_at_5() {
    let (v, _) = open("v5-basic.vault");
    assert_eq!(v.header().format_version, 5);
    let msg = b"state to bind";
    let m = v.local_state_mac(msg);
    let mut bad = vec![];
    assert!(v.verify_local_state_mac(msg, &m), "own MAC rejected at 5");
    if v.verify_local_state_mac(b"state to bind!", &m)
        || v.verify_local_state_mac(b"State to bind", &m)
        || v.verify_local_state_mac(b"", &m)
    {
        bad.push("a changed message verified".to_string());
    }
    for bit in 0..256 {
        let mut x = m;
        x[bit / 8] ^= 1 << (bit % 8);
        if v.verify_local_state_mac(msg, &x) {
            bad.push(format!("MAC with bit {bit} flipped verified"));
        }
    }
    let mut longer = m.to_vec();
    longer.push(0);
    let mut doubled = m.to_vec();
    doubled.extend_from_slice(&m);
    for (label, x) in [
        ("empty", vec![]),
        ("31 bytes", m[..31].to_vec()),
        ("1 byte", m[..1].to_vec()),
        ("33 bytes (MAC + 0)", longer),
        ("64 bytes (MAC twice)", doubled),
    ] {
        if v.verify_local_state_mac(msg, &x) {
            bad.push(format!("a {label} MAC verified"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
