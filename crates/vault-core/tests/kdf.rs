mod common;

use std::time::Duration;

use common::*;
use vault_core::KdfParams;
use vault_core::kdf::{
    RECOMMENDED_M_COST_KIB, RECOMMENDED_P_COST, RECOMMENDED_T_COST, TEST_M_COST_KIB,
};

#[test]
fn recommended_and_for_tests() {
    let r = KdfParams::recommended();
    assert_eq!(
        (r.m_cost_kib, r.t_cost, r.p_cost),
        (RECOMMENDED_M_COST_KIB, 3, 4)
    );
    let t = KdfParams::for_tests();
    assert_eq!((t.m_cost_kib, t.t_cost, t.p_cost), (TEST_M_COST_KIB, 1, 1));
    assert_ne!(r.salt, t.salt, "random salts");
    assert_ne!(KdfParams::recommended().salt, r.salt);
}

#[test]
fn validate_bounds() {
    use vault_core::VaultError;
    use vault_core::kdf::{MAX_M_COST_KIB, MAX_P_COST, MAX_T_COST};
    assert!(KdfParams::recommended().validate().is_ok());
    assert!(KdfParams::for_tests().validate().is_ok());
    let mut p = KdfParams::for_tests();
    p.m_cost_kib = MAX_M_COST_KIB;
    p.t_cost = MAX_T_COST;
    p.p_cost = MAX_P_COST;
    assert!(p.validate().is_ok());
    for edit in [
        (|p: &mut KdfParams| p.m_cost_kib = 0) as fn(&mut KdfParams),
        |p| p.m_cost_kib = MAX_M_COST_KIB + 1,
        |p| p.t_cost = 0,
        |p| p.t_cost = MAX_T_COST + 1,
        |p| p.p_cost = 0,
        |p| p.p_cost = MAX_P_COST + 1,
    ] {
        let mut p = KdfParams::for_tests();
        edit(&mut p);
        assert!(matches!(
            p.validate().unwrap_err(),
            VaultError::Malformed(_)
        ));
    }
}

/// V-08: a tampered `t_cost` must not turn every unlock attempt into a half-minute Argon2
/// run. Calibration never leaves `t = 3`, so 16 is already generous.
#[test]
fn t_cost_is_capped_at_16_in_validate_and_in_the_parser() {
    use vault_core::kdf::MAX_T_COST;
    use vault_core::{LockedVault, VaultError};
    assert_eq!(MAX_T_COST, 16);
    let mut p = KdfParams::for_tests();
    p.t_cost = 16;
    assert!(p.validate().is_ok());
    p.t_cost = 17;
    assert!(matches!(
        p.validate().unwrap_err(),
        VaultError::Malformed(m) if m.contains("t_cost")
    ));
    p.t_cost = 64;
    assert!(p.validate().is_err(), "the old ceiling is gone");

    // The parser rejects the header before any Argon2 work; 16 still parses (and the KEK is
    // simply wrong for the stored slots, so it is a WrongPassword, never a hang).
    let v = new_vault();
    let bytes = v.serialize();
    let t17 = rewrite(&bytes, |f| f.header.kdf.t_cost = 17);
    assert!(matches!(
        LockedVault::parse(&t17),
        Err(VaultError::Malformed(m)) if m.contains("t_cost")
    ));
    let t16 = rewrite(&bytes, |f| f.header.kdf.t_cost = 16);
    let locked = LockedVault::parse(&t16).unwrap();
    assert_eq!(locked.kdf_params().t_cost, 16);
    assert_eq!(locked.unlock(&pw()).unwrap_err(), VaultError::WrongPassword);
}

#[test]
fn calibrate_tiny_target_returns_recommended() {
    // One 64 MiB derivation always exceeds 1 ms, so no doubling happens.
    let p = KdfParams::calibrate(Duration::from_millis(1));
    assert_eq!(p.m_cost_kib, RECOMMENDED_M_COST_KIB);
    assert_eq!(p.t_cost, RECOMMENDED_T_COST);
    assert_eq!(p.p_cost, RECOMMENDED_P_COST);
    assert!(p.m_cost_kib >= RECOMMENDED_M_COST_KIB);
    assert!(
        p.validate().is_ok(),
        "calibrate never leaves the accepted bounds"
    );
}

/// Security review 2026-11-26 L-20: the recommended floor is what calibration starts from;
/// test parameters and anything with less memory or fewer passes are below it, lanes are not
/// part of it, and `validate` still accepts every such vault.
#[test]
fn below_recommended_floor() {
    use vault_core::kdf::{RECOMMENDED_MIN_M_COST_KIB, RECOMMENDED_MIN_T_COST};
    assert_eq!(
        (RECOMMENDED_MIN_M_COST_KIB, RECOMMENDED_MIN_T_COST),
        (64 * 1024, 3)
    );
    assert!(!KdfParams::recommended().below_recommended());
    assert!(!KdfParams::calibrate(Duration::ZERO).below_recommended());
    assert!(KdfParams::for_tests().below_recommended());
    let mut p = KdfParams::recommended();
    p.p_cost = 1;
    assert!(!p.below_recommended());
    p.t_cost = 2;
    assert!(p.below_recommended() && p.validate().is_ok());
    let mut p = KdfParams::recommended();
    p.m_cost_kib -= 1;
    assert!(p.below_recommended() && p.validate().is_ok());
}

/// Security review 2026-11-28 I-26: Argon2 needs 8 KiB per lane, and a header under that
/// used to pass the parser and fail only at unlock, inside the KDF. One KiB under the line is
/// `Malformed` at parse and refused by every call that takes new parameters; exactly on the
/// line it parses and derives.
#[test]
fn m_cost_under_8_kib_per_lane_is_malformed_at_parse_and_refused_at_create() {
    use vault_core::kdf::MIN_M_COST_KIB_PER_LANE;
    use vault_core::{LockedVault, UnlockedVault, VaultError};
    assert_eq!(MIN_M_COST_KIB_PER_LANE, 8);
    let bytes = new_vault().serialize();
    for p_cost in [1, 2, 4, 63, 64] {
        let with_m = |m_cost_kib| KdfParams {
            m_cost_kib,
            t_cost: 1,
            p_cost,
            ..KdfParams::for_tests()
        };

        let under = with_m(8 * p_cost - 1);
        assert!(matches!(
            under.validate().unwrap_err(),
            VaultError::Malformed(m) if m.contains("m_cost")
        ));
        let file = rewrite(&bytes, |f| f.header.kdf = under.clone());
        assert!(
            matches!(LockedVault::parse(&file), Err(VaultError::Malformed(m)) if m.contains("m_cost")),
            "p = {p_cost}: refused by the parser, before any Argon2 run"
        );
        let created =
            std::panic::catch_unwind(|| UnlockedVault::create(&pw(), under.clone(), device()));
        assert!(created.is_err(), "p = {p_cost}: create refuses (panics)");
        let mut v = new_vault();
        let header = v.header().clone();
        for result in [
            v.change_password(&pw(), &pw(), under.clone(), 1),
            v.change_password_and_rotate(&pw(), &pw(), under.clone(), 1),
        ] {
            assert!(matches!(result, Err(VaultError::Malformed(_))));
        }
        assert_eq!(v.header(), &header, "p = {p_cost}: nothing changed");

        let exact = with_m(8 * p_cost);
        assert!(exact.validate().is_ok(), "p = {p_cost}");
        // Parses; the unlock then runs Argon2 and fails only because the KEK is another one.
        let file = rewrite(&bytes, |f| f.header.kdf = exact.clone());
        let locked = LockedVault::parse(&file).unwrap();
        assert_eq!(locked.unlock(&pw()).unwrap_err(), VaultError::WrongPassword);
        // And a vault created on the line opens again.
        let made = UnlockedVault::create(&pw(), exact.clone(), device());
        let reopened = unlock(&made.serialize()).unwrap();
        assert_eq!(reopened.header().kdf, exact, "p = {p_cost}");
    }
}

/// What the pinned `argon2` crate says about a parameter combination, for the 32-byte KEK
/// this crate always asks for. No derivation.
fn argon2_accepts(p: &KdfParams) -> bool {
    argon2::Params::new(p.m_cost_kib, p.t_cost, p.p_cost, Some(32)).is_ok()
}

/// `true` inside the 01 §2 ranges, the part of `validate` that is this crate's own policy.
fn in_ranges(p: &KdfParams) -> bool {
    use vault_core::kdf::{MAX_M_COST_KIB, MAX_P_COST, MAX_T_COST};
    (1..=MAX_M_COST_KIB).contains(&p.m_cost_kib)
        && (1..=MAX_T_COST).contains(&p.t_cost)
        && (1..=MAX_P_COST).contains(&p.p_cost)
}

/// `validate` refuses exactly what the ranges or Argon2 refuse: Ok implies Argon2 builds its
/// parameters (so unlock cannot fail for a parameter reason), and inside the ranges nothing
/// Argon2 accepts is refused.
fn check_validate_matches_argon2(m_cost_kib: u32, t_cost: u32, p_cost: u32) {
    let p = KdfParams {
        m_cost_kib,
        t_cost,
        p_cost,
        salt: [0; 32],
    };
    let ok = p.validate().is_ok();
    assert_eq!(
        ok,
        in_ranges(&p) && argon2_accepts(&p),
        "validate({m_cost_kib}, {t_cost}, {p_cost}) = {ok}"
    );
    assert!(!ok || argon2_accepts(&p));
}

/// Every lane count and pass count of the accepted range (and one step outside each end)
/// against every memory cost around the lines that matter.
#[test]
fn validate_ok_implies_argon2_accepts_on_every_boundary() {
    use vault_core::kdf::{MAX_M_COST_KIB, MAX_P_COST, MAX_T_COST};
    let mut accepted = 0u32;
    for p_cost in 0..=MAX_P_COST + 1 {
        for t_cost in 0..=MAX_T_COST + 1 {
            let lane = 8 * p_cost;
            let around_lane = [lane.saturating_sub(1), lane, lane + 1];
            let fixed = [
                0,
                1,
                7,
                8,
                9,
                511,
                512,
                513,
                TEST_M_COST_KIB,
                RECOMMENDED_M_COST_KIB,
            ];
            let top = [
                MAX_M_COST_KIB - 1,
                MAX_M_COST_KIB,
                MAX_M_COST_KIB + 1,
                u32::MAX,
            ];
            for m_cost_kib in around_lane.into_iter().chain(fixed).chain(top) {
                check_validate_matches_argon2(m_cost_kib, t_cost, p_cost);
                let p = KdfParams {
                    m_cost_kib,
                    t_cost,
                    p_cost,
                    salt: [0; 32],
                };
                accepted += u32::from(p.validate().is_ok());
            }
        }
    }
    assert!(
        accepted > 5_000,
        "the loop reaches the accepted range: {accepted}"
    );
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(4_000))]

    /// The same law over sampled combinations: memory drawn half from the band where the
    /// per-lane minimum decides (0..=600 KiB), half from the whole range and just past it.
    #[test]
    fn validate_ok_implies_argon2_accepts_sampled(
        m_cost_kib in proptest::prop_oneof![0u32..=600, 0u32..=(1 << 20) + 1],
        t_cost in 0u32..=17,
        p_cost in 0u32..=65,
    ) {
        check_validate_matches_argon2(m_cost_kib, t_cost, p_cost);
    }
}
