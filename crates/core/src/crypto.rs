//! Reusable authenticated-record and key-derivation helpers built on the
//! existing Orion primitives. Capsule and protocol layers compose these
//! helpers with explicit domain-separation labels instead of inventing new
//! cryptographic primitives.

use crate::password::{hkdf_expand_sha256, hmac_sha256};
use orion::hazardous::aead::xchacha20poly1305;
use zeroize::Zeroize;

/// Derive a domain-separated 32-byte subkey from an existing 32-byte key.
pub fn derive_subkey(key: &[u8; 32], info: &[u8]) -> [u8; 32] {
    hkdf_expand_sha256(key, info)
}

/// Combine two independent 32-byte secrets with HKDF-Extract and a
/// domain-separated HKDF-Expand. Both inputs are required to recover the
/// output. This supports protection schemes that must cryptographically
/// require multiple independent credentials.
pub fn derive_dual_key(first: &[u8; 32], second: &[u8; 32], info: &[u8]) -> [u8; 32] {
    let mut prk = hmac_sha256(first, second);
    let derived = hkdf_expand_sha256(&prk, info);
    prk.zeroize();
    derived
}

/// Keyed authentication tag using the existing HMAC-SHA256 primitive.
pub fn hmac_sha256_auth(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    hmac_sha256(key, data)
}

/// Encrypt and authenticate a record with XChaCha20-Poly1305 using an explicit
/// 192-bit nonce and associated data. Returns ciphertext with the 16-byte tag.
pub fn xchacha_seal(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let key_obj = xchacha20poly1305::SecretKey::try_from(key.as_slice())
        .map_err(|error| format!("Invalid XChaCha20-Poly1305 key: {error:?}"))?;
    let nonce_obj = xchacha20poly1305::Nonce::from(*nonce);
    let mut output = vec![0u8; plaintext.len() + 16];
    if let Err(error) = xchacha20poly1305::XChaCha20Poly1305::seal(
        &key_obj,
        &nonce_obj,
        plaintext,
        if aad.is_empty() { None } else { Some(aad) },
        &mut output,
    ) {
        output.zeroize();
        return Err(format!("Failed to authenticate record: {error:?}"));
    }
    Ok(output)
}

/// Verify and decrypt an XChaCha20-Poly1305 record with associated data.
pub fn xchacha_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext.len() < 16 {
        return Err("Authenticated record is truncated".to_string());
    }
    let key_obj = xchacha20poly1305::SecretKey::try_from(key.as_slice())
        .map_err(|error| format!("Invalid XChaCha20-Poly1305 key: {error:?}"))?;
    let nonce_obj = xchacha20poly1305::Nonce::from(*nonce);
    let mut output = vec![0u8; ciphertext.len() - 16];
    if let Err(error) = xchacha20poly1305::XChaCha20Poly1305::open(
        &key_obj,
        &nonce_obj,
        ciphertext,
        if aad.is_empty() { None } else { Some(aad) },
        &mut output,
    ) {
        output.zeroize();
        return Err(format!("Failed to authenticate record: {error:?}"));
    }
    Ok(output)
}

/// Constant-time comparison for authentication tags.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xchacha_record_rejects_aad_key_nonce_and_ciphertext_changes() {
        let key = [7u8; 32];
        let nonce = [9u8; 24];
        let sealed = xchacha_seal(&key, &nonce, b"aad", b"secret").unwrap();
        assert_eq!(
            xchacha_open(&key, &nonce, b"aad", &sealed).unwrap(),
            b"secret"
        );
        assert!(xchacha_open(&key, &nonce, b"other", &sealed).is_err());
        assert!(xchacha_open(&[8u8; 32], &nonce, b"aad", &sealed).is_err());
        let mut tampered = sealed.clone();
        tampered[0] ^= 1;
        assert!(xchacha_open(&key, &nonce, b"aad", &tampered).is_err());
        assert!(xchacha_open(&key, &nonce, b"aad", &sealed[..15]).is_err());
    }

    #[test]
    fn dual_key_requires_both_independent_secrets() {
        let first = [1u8; 32];
        let second = [2u8; 32];
        let info = b"mitsuzo-test-dual";
        let combined = derive_dual_key(&first, &second, info);
        assert_eq!(combined, derive_dual_key(&first, &second, info));
        assert_ne!(combined, derive_dual_key(&[3u8; 32], &second, info));
        assert_ne!(combined, derive_dual_key(&first, &[4u8; 32], info));
        assert_ne!(combined, derive_dual_key(&second, &first, info));
        assert_ne!(combined, derive_subkey(&first, b"other"));
    }
}
