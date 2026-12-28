//! Authenticated metadata encryption for v2 pastes.
//!
//! Metadata is sealed with XChaCha20-Poly1305 under a key derived from the
//! paste content key with a dedicated domain-separation label. The outer
//! format is explicit and versioned so future metadata revisions can be
//! distinguished without changing legacy paste decoding.

use crate::password::hkdf_expand_sha256;
use orion::hazardous::aead::xchacha20poly1305;
use zeroize::Zeroize;

const METADATA_KEY_INFO: &[u8] = b"mitsuzo-encrypted-metadata-key-v2";
const METADATA_NONCE_LEN: usize = 24;
const METADATA_HEADER_LEN: usize = 8 + 2 + METADATA_NONCE_LEN;
const TAG_LEN: usize = 16;
/// Hard cap for one encrypted metadata blob (16 MiB) to keep parsers bounded.
pub const MAX_ENCRYPTED_METADATA_LEN: usize = 16 * 1024 * 1024;

/// Derive the dedicated metadata encryption key from the content key.
pub fn derive_metadata_key(content_key: &[u8; 32]) -> [u8; 32] {
    hkdf_expand_sha256(content_key, METADATA_KEY_INFO)
}

fn metadata_aad() -> [u8; 10] {
    let mut aad = [0u8; 10];
    aad[..8].copy_from_slice(mitsuzo_types::ENCRYPTED_METADATA_MAGIC);
    aad[8..].copy_from_slice(&mitsuzo_types::ENCRYPTED_METADATA_VERSION.to_le_bytes());
    aad
}

/// Encrypt metadata into the versioned envelope
/// `magic(8) || version(2) || nonce(24) || XChaCha20-Poly1305 ciphertext`.
pub fn encrypt_metadata(content_key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, String> {
    if plaintext.len() > MAX_ENCRYPTED_METADATA_LEN {
        return Err("Encrypted metadata is too large".to_string());
    }
    let mut key = derive_metadata_key(content_key);
    let mut nonce_bytes = [0u8; METADATA_NONCE_LEN];
    let result = (|| {
        getrandom::fill(&mut nonce_bytes)
            .map_err(|error| format!("Failed to generate metadata nonce: {error}"))?;
        let key_obj = xchacha20poly1305::SecretKey::try_from(key.as_slice())
            .map_err(|error| format!("Invalid metadata key: {error:?}"))?;
        let nonce = xchacha20poly1305::Nonce::from(nonce_bytes);
        let aad = metadata_aad();
        let mut output = vec![0u8; METADATA_HEADER_LEN + plaintext.len() + TAG_LEN];
        output[..8].copy_from_slice(mitsuzo_types::ENCRYPTED_METADATA_MAGIC);
        output[8..10].copy_from_slice(&mitsuzo_types::ENCRYPTED_METADATA_VERSION.to_le_bytes());
        output[10..METADATA_HEADER_LEN].copy_from_slice(&nonce_bytes);
        xchacha20poly1305::XChaCha20Poly1305::seal(
            &key_obj,
            &nonce,
            plaintext,
            Some(&aad),
            &mut output[METADATA_HEADER_LEN..],
        )
        .map_err(|error| format!("Failed to encrypt metadata: {error:?}"))?;
        Ok(output)
    })();
    key.zeroize();
    nonce_bytes.zeroize();
    result
}

/// Authenticate and decrypt a v2 encrypted metadata envelope.
pub fn decrypt_metadata(content_key: &[u8; 32], sealed: &[u8]) -> Result<Vec<u8>, String> {
    if sealed.len() > MAX_ENCRYPTED_METADATA_LEN + METADATA_HEADER_LEN + TAG_LEN {
        return Err("Encrypted metadata is too large".to_string());
    }
    if sealed.len() < METADATA_HEADER_LEN + TAG_LEN {
        return Err("Truncated encrypted metadata".to_string());
    }
    if &sealed[..8] != mitsuzo_types::ENCRYPTED_METADATA_MAGIC {
        return Err("Unsupported encrypted metadata format".to_string());
    }
    let version = u16::from_le_bytes([sealed[8], sealed[9]]);
    if version != mitsuzo_types::ENCRYPTED_METADATA_VERSION {
        return Err(format!("Unsupported encrypted metadata version {version}"));
    }
    let nonce_bytes: [u8; METADATA_NONCE_LEN] = sealed[10..METADATA_HEADER_LEN]
        .try_into()
        .map_err(|_| "Truncated metadata nonce".to_string())?;
    let ciphertext = &sealed[METADATA_HEADER_LEN..];
    let mut key = derive_metadata_key(content_key);
    let key_obj = xchacha20poly1305::SecretKey::try_from(key.as_slice())
        .map_err(|error| format!("Invalid metadata key: {error:?}"))?;
    key.zeroize();
    let nonce = xchacha20poly1305::Nonce::from(nonce_bytes);
    let aad = metadata_aad();
    let mut output = vec![0u8; ciphertext.len() - TAG_LEN];
    if let Err(error) = xchacha20poly1305::XChaCha20Poly1305::open(
        &key_obj,
        &nonce,
        ciphertext,
        Some(&aad),
        &mut output,
    ) {
        output.zeroize();
        return Err(format!(
            "Failed to authenticate encrypted metadata: {error:?}"
        ));
    }
    Ok(output)
}
