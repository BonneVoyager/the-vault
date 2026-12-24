//! Security review 2026-12-04 L-52 (02 "keys", 01 §3), written from the change statement: in a
//! file below format 3 a `password` slot is kept only when the KEK of the password used unwraps it
//! to the vault key in use. `unlock` drops the others from a never-stamped header; `upgrade_format`,
//! `change_password` and every rotation drop them from any header below 3; an unlock through
//! another slot kind keeps them; v3/v4 headers keep every password slot; a password whose slot
//! holds another key gets `WrongPassword`.
use rand::RngCore;
use spec_checks::*;
use vault_core::*;

const FPW: &str = FIXTURE_PW;

fn unlock_pw(b: &[u8], p: &str) -> Result<UnlockedVault, VaultError> {
    LockedVault::parse(b).and_then(|l| l.unlock(&pw(p)))
}
fn ids_of(b: &[u8]) -> Vec<Vec<u8>> {
    get(&split(b).header, "slots")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|s| bytes_of(get(s, "id").unwrap()))
        .collect()
}
struct Planted {
    file: Vec<u8>,
    /// ids of the planted slots that do not unwrap to the vault key under the password's KEK.
    foreign: Vec<Vec<u8>>,
    /// id of a planted password slot that wraps the vault key itself (legitimate duplicate).
    same_key: Vec<u8>,
}

/// `fixture` with extra password slots: one wrapping another key under the password's KEK
/// ("other-key"), one with garbage bytes, one that wraps the vault key (a legitimate duplicate).
/// With `enclave`, an enclave slot with KEK `[1; 32]` is added too.
fn plant(fixture_name: &str, enclave: bool) -> Planted {
    let bytes = fixture(fixture_name);
    let raw = split(&bytes);
    let o = indep::open_file(&bytes, FPW);
    let mut h = raw.header.clone();
    let vault_id = bytes_of(get(&h, "vault_id").unwrap());
    let kdf = get(&h, "kdf").unwrap().clone();
    let kek = indep::kek_password(
        FPW,
        &bytes_of(get(&kdf, "salt").unwrap()),
        u64_of(get(&kdf, "m_cost").unwrap()) as u32,
        u64_of(get(&kdf, "t_cost").unwrap()) as u32,
        u64_of(get(&kdf, "p_cost").unwrap()) as u32,
    );
    let template = get(&h, "slots").unwrap().as_array().unwrap()[0].clone();
    let wrapped_len = bytes_of(get(&template, "wrapped_key").unwrap()).len();
    let mut foreign = vec![];
    let mut same_key = vec![];
    let mut new_slots = vec![];
    for (kind, which) in [
        ("password", "other"),
        ("password", "garbage"),
        ("password", "same"),
    ] {
        let mut id = vec![0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let wrapped = match which {
            "other" => {
                let mut k2 = vec![0u8; 32];
                rand::rngs::OsRng.fill_bytes(&mut k2);
                indep::seal(
                    &kek,
                    &nonce,
                    &k2,
                    &indep::slot_aad(raw.version, &vault_id, &id, kind),
                )
            }
            "garbage" => {
                let mut g = vec![0u8; wrapped_len];
                rand::rngs::OsRng.fill_bytes(&mut g);
                g
            }
            _ => indep::seal(
                &kek,
                &nonce,
                &o.vault_key,
                &indep::slot_aad(raw.version, &vault_id, &id, kind),
            ),
        };
        let mut s = template.clone();
        set(&mut s, "id", Value::Bytes(id.clone()));
        set(&mut s, "nonce", Value::Bytes(nonce.to_vec()));
        set(&mut s, "wrapped_key", Value::Bytes(wrapped));
        match which {
            "same" => same_key = id,
            _ => foreign.push(id),
        }
        new_slots.push(s);
    }
    if enclave {
        let ekek = [1u8; 32];
        let mut id = vec![0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut id);
        let mut nonce = [0u8; 24];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let mut s = template.clone();
        set(&mut s, "kind", t("enclave"));
        set(&mut s, "id", Value::Bytes(id));
        set(&mut s, "nonce", Value::Bytes(nonce.to_vec()));
        let sid = bytes_of(get(&s, "id").unwrap());
        set(
            &mut s,
            "wrapped_key",
            Value::Bytes(indep::seal(
                &ekek,
                &nonce,
                &o.vault_key,
                &indep::slot_aad(raw.version, &vault_id, &sid, "enclave"),
            )),
        );
        new_slots.push(s);
    }
    if let Some(Value::Array(slots)) = get_mut(&mut h, "slots") {
        slots.extend(new_slots);
    }
    let recs: Vec<w1127::Rec> = o
        .items
        .iter()
        .map(|(id, ma, plain)| w1127::Rec {
            id: id.clone(),
            ma: *ma,
            plain: plain.clone(),
            extras: vec![],
        })
        .collect();
    let file = w1127::seal_file(raw.version, &h, &o.vault_key, &recs, &[]);
    Planted {
        file,
        foreign,
        same_key,
    }
}
/// v3 and v4 headers keep every password slot through an unlock and save.
#[test]
fn l52_05_an_unlock_and_save_keep_every_password_slot() {
    let mut bad = vec![];
    // 2026-12-23 (package 4g): a row at 5 (01 §2 "Version 3 and 4 headers keep every password
    // slot", inherited by 5).
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 3 and 4 removed.
    for fx in ["v5-basic.vault"] {
        let p = plant(fx, false);
        match unlock_pw(&p.file, FPW) {
            Ok(u) => {
                let ids = ids_of(&u.serialize());
                for f in p.foreign.iter().chain(std::iter::once(&p.same_key)) {
                    if !ids.contains(f) {
                        bad.push(format!("{fx}: a password slot was dropped by the unlock"));
                    }
                }
            }
            Err(e) => bad.push(format!("{fx}: planted file does not open: {e:?}")),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

/// A password whose slot holds another key gets `WrongPassword` from an open vault's operations:
/// a slot planted under the planter's own password wraps a key that is not this vault's, so that
/// password cannot change the password, rotate the key or upgrade the format; nothing changes.
#[test]
fn l52_06_password_whose_slot_holds_another_key_is_wrong_password() {
    const P2: &str = "planter's own password";
    let mut bad = vec![];
    // 2026-12-23 (package 4g): a row at 5.
    // 2026-12-23 (removal of formats 1 to 4, package 5c): the rows at 1 and 4 and the
    // `upgrade_format` call removed.
    for fx in ["v5-basic.vault"] {
        let bytes = fixture(fx);
        let raw = split(&bytes);
        let o = indep::open_file(&bytes, FPW);
        let mut h = raw.header.clone();
        let vault_id = bytes_of(get(&h, "vault_id").unwrap());
        let kdf = get(&h, "kdf").unwrap().clone();
        let kek2 = indep::kek_password(
            P2,
            &bytes_of(get(&kdf, "salt").unwrap()),
            u64_of(get(&kdf, "m_cost").unwrap()) as u32,
            u64_of(get(&kdf, "t_cost").unwrap()) as u32,
            u64_of(get(&kdf, "p_cost").unwrap()) as u32,
        );
        let mut k2 = vec![0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut k2);
        if let Some(Value::Array(slots)) = get_mut(&mut h, "slots") {
            let mut s = slots[0].clone();
            let mut sid = vec![0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut sid);
            let mut nonce = [0u8; 24];
            rand::rngs::OsRng.fill_bytes(&mut nonce);
            set(&mut s, "id", Value::Bytes(sid.clone()));
            set(&mut s, "nonce", Value::Bytes(nonce.to_vec()));
            set(
                &mut s,
                "wrapped_key",
                Value::Bytes(indep::seal(
                    &kek2,
                    &nonce,
                    &k2,
                    &indep::slot_aad(raw.version, &vault_id, &sid, "password"),
                )),
            );
            slots.push(s);
        }
        let recs: Vec<w1127::Rec> = o
            .items
            .iter()
            .map(|(id, ma, plain)| w1127::Rec {
                id: id.clone(),
                ma: *ma,
                plain: plain.clone(),
                extras: vec![],
            })
            .collect();
        let file = w1127::seal_file(raw.version, &h, &o.vault_key, &recs, &[]);
        let mut u = match unlock_pw(&file, FPW) {
            Ok(u) => u,
            Err(e) => {
                bad.push(format!(
                    "{fx}: planted file does not open with its password: {e:?}"
                ));
                continue;
            }
        };
        let tag = u.local_state_tag();
        let before = snap_vault(&u);
        let wrong = |r: Result<(), VaultError>| matches!(r, Err(VaultError::WrongPassword));
        let kdf_t = KdfParams::for_tests();
        let results = [
            (
                "change_password",
                u.change_password(&pw(P2), &pw("x new Pa55"), kdf_t.clone(), 9_000),
            ),
            ("rotate_vault_key", u.rotate_vault_key(&pw(P2), 9_000)),
            (
                "change_password_and_rotate",
                u.change_password_and_rotate(&pw(P2), &pw("x new Pa55"), kdf_t, 9_000),
            ),
        ];
        for (label, r) in results {
            if !wrong(r.clone()) {
                bad.push(format!("{fx} {label}: {r:?}, want WrongPassword"));
            }
        }
        if u.local_state_tag() != tag || snap_vault(&u) != before {
            bad.push(format!("{fx}: a refused operation changed the vault"));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}
