//! Private crypto helpers: Argon2id KEK, HKDF subkeys, XChaCha20-Poly1305 seal/open and key
//! wrap/unwrap. Nothing here composes AAD; see [`crate::format`] for the AAD layouts.
//!
//! Only RustCrypto primitives are used. There is deliberately no comparison code of our own:
//! the secret-dependent comparisons are the AEAD tag check and, for `local_state_mac`
//! (01 §3), the `hmac` crate's `verify_slice`.

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::RngCore;
use rand::rngs::OsRng;
use secrecy::{ExposeSecret, SecretString, SecretVec};
use sha2::Sha256;
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::VaultError;
use crate::kdf::KdfParams;

/// Length of every symmetric key in the format.
pub(crate) const KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 nonce length.
pub(crate) const NONCE_LEN: usize = 24;
/// Poly1305 tag length.
pub(crate) const TAG_LEN: usize = 16;
/// Length of a wrapped `vault_key`: 32 bytes ciphertext + 16 bytes tag.
pub(crate) const WRAPPED_KEY_LEN: usize = KEY_LEN + TAG_LEN;

/// A 32-byte key that is wiped on drop.
pub(crate) type Key32 = Zeroizing<[u8; KEY_LEN]>;
/// A 24-byte XChaCha20 nonce. Nonces are public; no zeroization needed.
pub(crate) type Nonce = [u8; NONCE_LEN];

const HKDF_INFO_ITEM: &[u8] = b"vault/item/v1";
const HKDF_INFO_MANIFEST: &[u8] = b"vault/manifest/v1";
const HKDF_INFO_ATTACHMENT: &[u8] = b"vault/attachment/v1";
const HKDF_INFO_LOCAL_STATE: &[u8] = b"vault/local-state/v1";
const HKDF_INFO_LOCAL_STATE_MAC: &[u8] = b"vault/local-state-mac/v1";
/// Length of a `local_state_mac`: the full HMAC-SHA256 output, never truncated.
pub(crate) const MAC_LEN: usize = 32;

/// Fresh 24-byte nonce from the OS RNG (01 §5).
pub(crate) fn random_nonce() -> Nonce {
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Fresh random 32-byte key from the OS RNG.
pub(crate) fn random_key() -> Key32 {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    OsRng.fill_bytes(key.as_mut());
    key
}

/// `Argon2id(NFC(password), salt, m, t, p) -> 32 bytes` (01 §2).
///
/// Returns [`VaultError::Malformed`] if the parameters fail [`KdfParams::validate`]. That
/// range includes everything Argon2 requires of the parameters (e.g. `m_cost >= 8 * p_cost`;
/// security review 2026-11-28 I-26), and the parser runs the same check, so a header that
/// parsed never fails here: the `Params::new` arm below is unreachable after `validate`, and
/// the derivation itself can then only refuse a password longer than `u32::MAX` bytes (the
/// output and salt lengths are this crate's constants).
pub(crate) fn derive_kek(password: &SecretString, params: &KdfParams) -> Result<Key32, VaultError> {
    params.validate()?;
    // The NFC pass has to materialise a new String; it is moved (not copied) into Zeroizing.
    let normalized: Zeroizing<String> = Zeroizing::new(password.expose_secret().nfc().collect());
    let argon_params = Params::new(
        params.m_cost_kib,
        params.t_cost,
        params.p_cost,
        Some(KEY_LEN),
    )
    .map_err(|e| VaultError::Malformed(format!("invalid kdf params: {e}")))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, argon_params);
    let mut kek = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(normalized.as_bytes(), &params.salt, kek.as_mut())
        .map_err(|e| VaultError::Malformed(format!("kdf failed: {e}")))?;
    Ok(kek)
}

/// Copy a caller-supplied KEK (an `enclave` slot's Keychain key) into a zeroizing 32-byte key.
///
/// Returns [`VaultError::Malformed`] if the length is not exactly [`KEY_LEN`]: a KEK of any
/// other length can never have wrapped a slot, and reporting it as `WrongPassword` would hide
/// a caller bug.
pub(crate) fn kek_from_bytes(kek: &SecretVec<u8>) -> Result<Key32, VaultError> {
    let bytes = kek.expose_secret();
    if bytes.len() != KEY_LEN {
        return Err(VaultError::Malformed(format!(
            "kek must be {KEY_LEN} bytes, got {}",
            bytes.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(bytes);
    Ok(key)
}

/// The vault key and every subkey derived from it (01 §3). No `Debug`.
pub(crate) struct Keys {
    /// Random at creation, never derived, never exported. Read only by slot management
    /// (`change_password`, `add_enclave_slot`, `rotate_vault_key`) to wrap it into a slot.
    pub vault_key: Key32,
    /// `HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/item/v1")`.
    pub item_key: Key32,
    /// `HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/manifest/v1")`.
    pub manifest_key: Key32,
    /// `HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/attachment/v1")`. Derived for
    /// spec completeness; attachments arrive in v1.1 so it is unused today.
    #[allow(dead_code)]
    pub attach_key: Key32,
    /// `HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/local-state/v1")` (01 §3,
    /// security review 2026-11-28 L-39). **Not a key and never used as one**: nothing is
    /// sealed, wrapped or derived under it. It is a value only a holder of `vault_key` can
    /// compute, handed out by `UnlockedVault::local_state_tag` for an application to
    /// store beside its per-vault state and compare for equality. Its own HKDF label keeps
    /// it independent of the three subkeys above; held in the same wiping type as they
    /// are, although it is not a secret.
    pub local_state_tag: Key32,
    /// `HKDF-SHA256(ikm=vault_key, salt=vault_id, info="vault/local-state-mac/v1")` (01 §3,
    /// owner decision 2026-12-04). The key of [`local_state_mac`] and of nothing else: it
    /// seals, wraps and derives nothing, never leaves this crate and is never stored. Its
    /// own HKDF label keeps it independent of the subkeys and of `local_state_tag`.
    pub local_state_mac_key: Key32,
}

impl Keys {
    pub fn from_vault_key(vault_key: Key32, vault_id: Uuid) -> Self {
        let item_key = hkdf_subkey(&vault_key, vault_id, HKDF_INFO_ITEM);
        let manifest_key = hkdf_subkey(&vault_key, vault_id, HKDF_INFO_MANIFEST);
        let attach_key = hkdf_subkey(&vault_key, vault_id, HKDF_INFO_ATTACHMENT);
        let local_state_tag = local_state_tag(&vault_key, vault_id);
        let local_state_mac_key = hkdf_subkey(&vault_key, vault_id, HKDF_INFO_LOCAL_STATE_MAC);
        Self {
            vault_key,
            item_key,
            manifest_key,
            attach_key,
            local_state_tag,
            local_state_mac_key,
        }
    }
}

/// HMAC-SHA256 keyed with `key` (a `local_state_mac_key`). A 32-byte key is shorter than
/// the SHA-256 block, so `new_from_slice` cannot fail.
///
/// Limit: the transient `Hmac<Sha256>` state (key-dependent pads) is not wiped when dropped
/// (`hmac` 0.12.1 has no zeroize support), like the `Hkdf` state in [`hkdf_subkey`].
fn local_state_hmac(key: &Key32, msg: &[u8]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key.as_ref())
        .expect("HMAC accepts a key of any length");
    mac.update(msg);
    mac
}

/// `local_state_mac(msg) = HMAC-SHA256(local_state_mac_key, msg)` (01 §3). `msg` is opaque
/// bytes here. The output is not a secret (it is stored beside the message).
pub(crate) fn local_state_mac(key: &Key32, msg: &[u8]) -> [u8; MAC_LEN] {
    local_state_hmac(key, msg).finalize().into_bytes().into()
}

/// Whether `mac` is [`local_state_mac`] of `msg` under `key`. The comparison is the `hmac`
/// crate's `verify_slice`: constant-time over the 32 bytes, and `false` at once for a
/// `mac` of any other length (a truncated MAC is never accepted; the length is not secret).
pub(crate) fn local_state_mac_verify(key: &Key32, msg: &[u8], mac: &[u8]) -> bool {
    local_state_hmac(key, msg).verify_slice(mac).is_ok()
}

/// The `local_state_tag` of 01 §3 for `vault_key` under `vault_id`, exactly as
/// [`Keys::from_vault_key`] derives it. Used on its own to ask whether a key just unwrapped
/// from a slot is the vault key a session already runs on: two keys under one vault id have
/// the same tag only when they are the same key, and the tag is public by design, so the
/// two tags are compared with a plain `==` and the keys themselves are never compared
/// (the same comparison `restore_content_from` makes between two open vaults).
pub(crate) fn local_state_tag(vault_key: &Key32, vault_id: Uuid) -> Key32 {
    hkdf_subkey(vault_key, vault_id, HKDF_INFO_LOCAL_STATE)
}

fn hkdf_subkey(vault_key: &Key32, vault_id: Uuid, info: &[u8]) -> Key32 {
    let hk = Hkdf::<Sha256>::new(Some(vault_id.as_bytes()), vault_key.as_ref());
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, okm.as_mut())
        .expect("32-byte HKDF-SHA256 output is always within the 255*32 limit");
    okm
}

fn cipher(key: &Key32) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(Key::from_slice(key.as_ref()))
}

/// XChaCha20-Poly1305 encrypt. Returns `ciphertext || tag`. Infallible for in-memory sizes.
pub(crate) fn seal(key: &Key32, nonce: &Nonce, aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    cipher(key)
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("XChaCha20-Poly1305 encryption of an in-memory buffer cannot fail")
}

/// XChaCha20-Poly1305 decrypt. `None` on any tag failure (wrong key, nonce, AAD or ciphertext).
/// The tag comparison inside the AEAD is the only comparison; we add none of our own.
pub(crate) fn open(
    key: &Key32,
    nonce: &Nonce,
    aad: &[u8],
    ct: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    cipher(key)
        .decrypt(XNonce::from_slice(nonce), Payload { msg: ct, aad })
        .ok()
        .map(Zeroizing::new)
}

/// Wrap `vault_key` under `kek` for a key slot: 48 bytes = 32 ct + 16 tag.
pub(crate) fn wrap_key(
    kek: &Key32,
    nonce: &Nonce,
    aad: &[u8],
    vault_key: &Key32,
) -> [u8; WRAPPED_KEY_LEN] {
    let ct = seal(kek, nonce, aad, vault_key.as_ref());
    let mut out = [0u8; WRAPPED_KEY_LEN];
    out.copy_from_slice(&ct);
    out
}

/// Unwrap a slot's `wrapped_key`. `None` if the tag fails.
pub(crate) fn unwrap_key(
    kek: &Key32,
    nonce: &Nonce,
    aad: &[u8],
    wrapped: &[u8; WRAPPED_KEY_LEN],
) -> Option<Key32> {
    let plain = open(kek, nonce, aad, wrapped)?;
    if plain.len() != KEY_LEN {
        return None;
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&plain);
    Some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_is_nfc_normalised_before_argon2() {
        let params = KdfParams::for_tests();
        // "é" as precomposed U+00E9 vs decomposed "e" + U+0301.
        let a = SecretString::new("caf\u{e9}".to_owned());
        let b = SecretString::new("cafe\u{301}".to_owned());
        let ka = derive_kek(&a, &params).unwrap();
        let kb = derive_kek(&b, &params).unwrap();
        assert_eq!(ka.as_ref(), kb.as_ref());
    }

    #[test]
    fn invalid_kdf_params_are_malformed() {
        let mut params = KdfParams::for_tests();
        params.m_cost_kib = 1;
        let err = derive_kek(&SecretString::new("x".to_owned()), &params).unwrap_err();
        assert!(matches!(err, VaultError::Malformed(_)));
    }

    #[test]
    fn wrap_unwrap_roundtrip_and_aad_binding() {
        let kek = random_key();
        let vk = random_key();
        let nonce = random_nonce();
        let wrapped = wrap_key(&kek, &nonce, b"aad", &vk);
        assert_eq!(
            unwrap_key(&kek, &nonce, b"aad", &wrapped).unwrap().as_ref(),
            vk.as_ref()
        );
        assert!(unwrap_key(&kek, &nonce, b"aae", &wrapped).is_none());
        assert!(unwrap_key(&random_key(), &nonce, b"aad", &wrapped).is_none());
    }

    #[test]
    fn subkeys_differ_per_info_and_vault_id() {
        let vk = random_key();
        let a = Keys::from_vault_key(vk.clone(), Uuid::from_u128(1));
        let b = Keys::from_vault_key(vk, Uuid::from_u128(2));
        assert_ne!(a.item_key.as_ref(), a.manifest_key.as_ref());
        assert_ne!(a.item_key.as_ref(), a.attach_key.as_ref());
        assert_ne!(a.item_key.as_ref(), b.item_key.as_ref());
    }

    /// 01 §3 for a fixed key and id: each of the four outputs is HKDF-SHA256 with the vault
    /// id as salt and its own label, computed here with the `hkdf` crate directly and
    /// pinned as hex from a second implementation (Python `hmac`/`hashlib`, RFC 5869 by
    /// hand; 2026-11-29). `local_state_tag` differs from the vault key and from each of
    /// the three subkeys.
    #[test]
    fn local_state_tag_known_answer_and_independence_from_the_subkeys() {
        let vault_key = Zeroizing::new([0x42u8; KEY_LEN]);
        let vault_id = Uuid::from_u128(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);
        let keys = Keys::from_vault_key(vault_key.clone(), vault_id);
        let hex = |d: &[u8]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let direct = |info: &[u8]| {
            let mut out = [0u8; 32];
            Hkdf::<Sha256>::new(Some(vault_id.as_bytes()), vault_key.as_ref())
                .expand(info, &mut out)
                .unwrap();
            out
        };
        let outputs = [
            (
                "vault/local-state/v1",
                keys.local_state_tag.as_ref(),
                "07f348f728aada344cd2fb05b8509eb36b915445986b44a8016375c54a78e0a0",
            ),
            (
                "vault/item/v1",
                keys.item_key.as_ref(),
                "fc8da11d85f4ac51a7f64236bf9dd899fb80059b8ff612985f8b6399fcb33c22",
            ),
            (
                "vault/manifest/v1",
                keys.manifest_key.as_ref(),
                "9cb6adc5a0f246fc382bf29b8707222987110a2c876f97c35ca6b7dac7c02734",
            ),
            (
                "vault/attachment/v1",
                keys.attach_key.as_ref(),
                "a9ae4833f3abbea6aa97f1e98aa949bc004ee4569dd96207f4d92a585a2215ef",
            ),
        ];
        for (info, got, pinned) in outputs {
            assert_eq!(got, &direct(info.as_bytes()), "{info}: hkdf crate");
            assert_eq!(hex(got), pinned, "{info}: pinned vector");
        }
        let tag = keys.local_state_tag.as_ref();
        assert_ne!(tag, keys.vault_key.as_ref());
        assert_ne!(tag, keys.item_key.as_ref());
        assert_ne!(tag, keys.manifest_key.as_ref());
        assert_ne!(tag, keys.attach_key.as_ref());

        // Another key under the same vault id, and the same key under another id.
        let other_key = Keys::from_vault_key(Zeroizing::new([0x43u8; KEY_LEN]), vault_id);
        assert_ne!(other_key.local_state_tag.as_ref(), tag);
        let other_id = Keys::from_vault_key(vault_key, Uuid::from_u128(1));
        assert_ne!(other_id.local_state_tag.as_ref(), tag);
    }
    /// 01 §3 `local_state_mac_key` and `local_state_mac` for a fixed key, id and message,
    /// pinned as hex from a second implementation (Python `hmac`/`hashlib`: RFC 5869
    /// extract and expand by hand, then RFC 2104 HMAC; 2026-12-04; the same script
    /// reproduces the `local_state_tag` vector pinned above). The key is HKDF under its
    /// own label and differs from the vault key, the three subkeys and the tag; the MAC is
    /// the full 32 bytes of HMAC-SHA256.
    #[test]
    fn local_state_mac_key_and_mac_known_answers() {
        let vault_key = Zeroizing::new([0x42u8; KEY_LEN]);
        let vault_id = Uuid::from_u128(0x0011_2233_4455_6677_8899_aabb_ccdd_eeff);
        let keys = Keys::from_vault_key(vault_key.clone(), vault_id);
        let hex = |d: &[u8]| d.iter().map(|b| format!("{b:02x}")).collect::<String>();

        let mut direct = [0u8; 32];
        Hkdf::<Sha256>::new(Some(vault_id.as_bytes()), vault_key.as_ref())
            .expand(b"vault/local-state-mac/v1", &mut direct)
            .unwrap();
        let key = keys.local_state_mac_key.as_ref();
        assert_eq!(key, &direct, "hkdf crate");
        assert_eq!(
            hex(key),
            "a9f311670eebd0ba7b7ef26f84b908c8560c02eeac7edcd6421be5e922304704"
        );
        for other in [
            &keys.vault_key,
            &keys.item_key,
            &keys.manifest_key,
            &keys.attach_key,
            &keys.local_state_tag,
        ] {
            assert_ne!(key, other.as_ref(), "domain separation by `info`");
        }

        let msg = b"vault/touch-policy/v1 test message";
        let mac = local_state_mac(&keys.local_state_mac_key, msg);
        assert_eq!(
            hex(&mac),
            "f885d4d4c1b872b8bc6fa50bf13e04fe3ee9d0c8694d54a1795d7f2fe7caba0c"
        );
        assert_eq!(
            hex(&local_state_mac(&keys.local_state_mac_key, b"")),
            "954624b2c4bc3b38d8e81e2bb31472f5527d052394f0664eab8fe6cc5c0e67d3"
        );
        assert!(local_state_mac_verify(&keys.local_state_mac_key, msg, &mac));
        // The MAC is keyed with the MAC key and with no other value of the vault.
        for other in [
            &keys.vault_key,
            &keys.item_key,
            &keys.manifest_key,
            &keys.attach_key,
            &keys.local_state_tag,
        ] {
            assert_ne!(local_state_mac(other, msg), mac);
            assert!(!local_state_mac_verify(other, msg, &mac));
        }
    }

    /// The same vault key under another vault id, and another vault key under the same
    /// id, give another MAC key and so another MAC, and neither verifies the other's.
    #[test]
    fn local_state_mac_depends_on_the_vault_key_and_on_the_vault_id() {
        let vault_key = Zeroizing::new([0x42u8; KEY_LEN]);
        let id = Uuid::from_u128(7);
        let ours = Keys::from_vault_key(vault_key.clone(), id);
        let other_id = Keys::from_vault_key(vault_key, Uuid::from_u128(8));
        let other_key = Keys::from_vault_key(Zeroizing::new([0x43u8; KEY_LEN]), id);
        let msg = b"label/v1 payload";
        let mac = local_state_mac(&ours.local_state_mac_key, msg);
        assert_eq!(mac, local_state_mac(&ours.local_state_mac_key, msg));
        for other in [&other_id, &other_key] {
            assert_ne!(
                other.local_state_mac_key.as_ref(),
                ours.local_state_mac_key.as_ref()
            );
            assert_ne!(local_state_mac(&other.local_state_mac_key, msg), mac);
            assert!(!local_state_mac_verify(
                &other.local_state_mac_key,
                msg,
                &mac
            ));
        }
    }

    /// `verify_slice` semantics through the wrapper: every single-bit change of the MAC
    /// and of the message is refused, and so is a MAC of any length but 32 (a prefix, the
    /// empty slice, the MAC with a byte appended).
    #[test]
    fn local_state_mac_verify_refuses_any_bit_flip_and_any_other_length() {
        let key = random_key();
        let msg = b"label/v1 some state".to_vec();
        let mac = local_state_mac(&key, &msg);
        assert_eq!(mac.len(), MAC_LEN);
        assert!(local_state_mac_verify(&key, &msg, &mac));
        for bit in 0..MAC_LEN * 8 {
            let mut bad = mac;
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(!local_state_mac_verify(&key, &msg, &bad), "mac bit {bit}");
        }
        for bit in 0..msg.len() * 8 {
            let mut bad = msg.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(!local_state_mac_verify(&key, &bad, &mac), "msg bit {bit}");
        }
        for len in (0..MAC_LEN).chain([MAC_LEN + 1]) {
            let mut other = mac.to_vec();
            other.resize(len, 0);
            assert!(!local_state_mac_verify(&key, &msg, &other), "length {len}");
        }
        assert!(!local_state_mac_verify(&key, &msg[..msg.len() - 1], &mac));
        assert!(!local_state_mac_verify(&key, b"", &mac));
    }
}
