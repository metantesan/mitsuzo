//! Fixed-size final content commitment record.
//!
//! The commitment is encrypted under a domain-separated subkey of the content
//! key with a fresh random 192-bit nonce. It is separate from the per-chunk
//! content encryption nonce sequence and from the bundle archive hash record.
//! Re-sealing a commitment (for example when importing a legacy v2 paste)
//! always generates a new nonce.

use crate::error::CapsuleError;
use mitsuzo_core::{constant_time_eq, derive_subkey, xchacha_open, xchacha_seal};
use mitsuzo_types::CAPSULE_COMMITMENT_RECORD_LEN;
use zeroize::Zeroize;

pub const COMMITMENT_MAGIC: &[u8; 8] = b"MITSUCM1";
pub const COMMITMENT_VERSION: u16 = 1;
pub const COMMITMENT_RECORD_LEN: usize = CAPSULE_COMMITMENT_RECORD_LEN;
const COMMITMENT_NONCE_LEN: usize = 24;
const COMMITMENT_BODY_LEN: usize = 156;
const COMMITMENT_KEY_INFO: &[u8] = b"mitsuzo-capsule-content-commitment-key-v1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapsuleCommitmentFields {
    pub content_id: [u8; 16],
    pub total_chunks: u32,
    pub archive_len: u64,
    pub descriptor_hash: [u8; 32],
    pub metadata_hash: [u8; 32],
    pub manifest_hash: [u8; 32],
    pub archive_hash: [u8; 32],
}

impl CapsuleCommitmentFields {
    fn encode_body(&self) -> [u8; COMMITMENT_BODY_LEN] {
        let mut body = [0u8; COMMITMENT_BODY_LEN];
        let mut offset = 0usize;
        body[offset..offset + 16].copy_from_slice(&self.content_id);
        offset += 16;
        body[offset..offset + 4].copy_from_slice(&self.total_chunks.to_le_bytes());
        offset += 4;
        body[offset..offset + 8].copy_from_slice(&self.archive_len.to_le_bytes());
        offset += 8;
        body[offset..offset + 32].copy_from_slice(&self.descriptor_hash);
        offset += 32;
        body[offset..offset + 32].copy_from_slice(&self.metadata_hash);
        offset += 32;
        body[offset..offset + 32].copy_from_slice(&self.manifest_hash);
        offset += 32;
        body[offset..offset + 32].copy_from_slice(&self.archive_hash);
        body
    }

    fn decode_body(body: &[u8]) -> Result<Self, CapsuleError> {
        if body.len() != COMMITMENT_BODY_LEN {
            return Err(CapsuleError::InvalidCommitment);
        }
        let mut offset = 0usize;
        let mut content_id = [0u8; 16];
        content_id.copy_from_slice(&body[offset..offset + 16]);
        offset += 16;
        let total_chunks = u32::from_le_bytes(
            body[offset..offset + 4]
                .try_into()
                .map_err(|_| CapsuleError::InvalidCommitment)?,
        );
        offset += 4;
        let archive_len = u64::from_le_bytes(
            body[offset..offset + 8]
                .try_into()
                .map_err(|_| CapsuleError::InvalidCommitment)?,
        );
        offset += 8;
        let mut descriptor_hash = [0u8; 32];
        descriptor_hash.copy_from_slice(&body[offset..offset + 32]);
        offset += 32;
        let mut metadata_hash = [0u8; 32];
        metadata_hash.copy_from_slice(&body[offset..offset + 32]);
        offset += 32;
        let mut manifest_hash = [0u8; 32];
        manifest_hash.copy_from_slice(&body[offset..offset + 32]);
        offset += 32;
        let mut archive_hash = [0u8; 32];
        archive_hash.copy_from_slice(&body[offset..offset + 32]);
        Ok(Self {
            content_id,
            total_chunks,
            archive_len,
            descriptor_hash,
            metadata_hash,
            manifest_hash,
            archive_hash,
        })
    }
}

fn commitment_aad() -> [u8; 10] {
    let mut aad = [0u8; 10];
    aad[..8].copy_from_slice(COMMITMENT_MAGIC);
    aad[8..].copy_from_slice(&COMMITMENT_VERSION.to_le_bytes());
    aad
}

pub fn seal_capsule_commitment(
    content_key: &[u8; 32],
    fields: &CapsuleCommitmentFields,
) -> Result<Vec<u8>, CapsuleError> {
    let mut nonce = [0u8; COMMITMENT_NONCE_LEN];
    getrandom::fill(&mut nonce)
        .map_err(|error| CapsuleError::Runtime(format!("randomness unavailable: {error}")))?;
    let mut key = derive_subkey(content_key, COMMITMENT_KEY_INFO);
    let mut body = fields.encode_body();
    let result = (|| {
        let sealed = xchacha_seal(&key, &nonce, &commitment_aad(), &body)
            .map_err(CapsuleError::Integrity)?;
        let mut record = Vec::with_capacity(COMMITMENT_RECORD_LEN);
        record.extend_from_slice(COMMITMENT_MAGIC);
        record.extend_from_slice(&COMMITMENT_VERSION.to_le_bytes());
        record.extend_from_slice(&nonce);
        record.extend_from_slice(&sealed);
        if record.len() != COMMITMENT_RECORD_LEN {
            return Err(CapsuleError::Runtime(
                "commitment record length mismatch".to_string(),
            ));
        }
        Ok(record)
    })();
    key.zeroize();
    body.zeroize();
    nonce.zeroize();
    result
}

pub fn verify_capsule_commitment(
    content_key: &[u8; 32],
    record: &[u8],
) -> Result<CapsuleCommitmentFields, CapsuleError> {
    if record.len() != COMMITMENT_RECORD_LEN {
        return Err(CapsuleError::InvalidCommitment);
    }
    if &record[..8] != COMMITMENT_MAGIC {
        return Err(CapsuleError::InvalidCommitment);
    }
    let version = u16::from_le_bytes(
        record[8..10]
            .try_into()
            .map_err(|_| CapsuleError::InvalidCommitment)?,
    );
    if version != COMMITMENT_VERSION {
        return Err(CapsuleError::InvalidCommitment);
    }
    let mut nonce = [0u8; COMMITMENT_NONCE_LEN];
    nonce.copy_from_slice(&record[10..10 + COMMITMENT_NONCE_LEN]);
    let sealed = &record[10 + COMMITMENT_NONCE_LEN..];
    let mut key = derive_subkey(content_key, COMMITMENT_KEY_INFO);
    let mut opened = xchacha_open(&key, &nonce, &commitment_aad(), sealed)
        .map_err(|_| CapsuleError::InvalidCommitment)?;
    key.zeroize();
    let fields = CapsuleCommitmentFields::decode_body(&opened);
    opened.zeroize();
    fields
}

/// Validate a fixed-size record with constant-time header/length checks; the
/// cryptographic check happens in `verify_capsule_commitment`.
pub fn commitment_record_is_well_formed(record: &[u8]) -> bool {
    record.len() == COMMITMENT_RECORD_LEN
        && record[..8] == *COMMITMENT_MAGIC
        && constant_time_eq(&record[8..10], &COMMITMENT_VERSION.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitsuzo_core::generate_content_key;

    #[test]
    fn commitment_is_fixed_length_and_authenticated() {
        let key = [3u8; 32];
        let fields = CapsuleCommitmentFields {
            content_id: [5u8; 16],
            total_chunks: 2,
            archive_len: 123,
            descriptor_hash: [6u8; 32],
            metadata_hash: [7u8; 32],
            manifest_hash: [8u8; 32],
            archive_hash: [9u8; 32],
        };
        let first = seal_capsule_commitment(&key, &fields).unwrap();
        let second = seal_capsule_commitment(&key, &fields).unwrap();
        assert_eq!(first.len(), CAPSULE_COMMITMENT_RECORD_LEN);
        assert_ne!(first, second, "fresh nonce must be used each seal");
        assert_eq!(verify_capsule_commitment(&key, &first).unwrap(), fields);
        let mut tampered = first.clone();
        tampered[COMMITMENT_RECORD_LEN - 1] ^= 1;
        assert_eq!(
            verify_capsule_commitment(&key, &tampered),
            Err(CapsuleError::InvalidCommitment)
        );
        assert!(verify_capsule_commitment(&[4u8; 32], &first).is_err());
        let generated = generate_content_key().unwrap();
        assert_ne!(generated, [0u8; 32]);
    }
}
