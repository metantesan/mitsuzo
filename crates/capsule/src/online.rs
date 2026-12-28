//! Online paste interop without payload re-encryption.
//!
//! Importing a legacy v2 paste keeps its content ciphertext and encrypted
//! metadata bytes intact, verifies the legacy v2 commitment in its original
//! context, and only creates a new capsule envelope and fresh capsule
//! commitment. Exporting to a capsule-backed protocol v3 paste reuses the
//! capsule payload and capsule commitment unchanged while building a fresh
//! server delivery policy/key envelope. Importing a v3 paste reconstructs the
//! canonical immutable descriptor and reuses the payload and commitment bytes.

use crate::capsule::{
    assemble_capsule, seal_capsule_commitment_for_content, verify_online_capsule_commitment,
};
use crate::descriptor::{
    CapsuleDescriptor, content_chunk_count, descriptor_hash, random_content_id,
};
use crate::error::CapsuleError;
use crate::keyring::{Keyring, ProtectionSpec, build_keyring};
use crate::recipient::RecipientPublicKey;
use mitsuzo_bundle::{BundleManifest, decode_manifest, validate_manifest};
use mitsuzo_core::{
    ContentCipherKind, V2CommitmentContext, blake3_digest, compute_burn_receipt, decrypt_metadata,
    encrypt_setup, get_ciphertext_size, seal_content_key_for_xwing, verify_v2_commitment,
};
use mitsuzo_types::{
    CAPSULE_COMMITMENT_RECORD_LEN, CreatePasteV2Request, GetPasteV2Header, KeyEnvelope,
    PROTOCOL_VERSION_CAPSULE, RecipientEnvelope, v2_commitment_ciphertext_len,
};

pub struct LegacyV2CapsuleSource<'a> {
    pub paste_id: &'a str,
    pub cipher: mitsuzo_types::CipherSuite,
    pub nonce: &'a [u8],
    pub total_chunks: u32,
    pub encrypted_metadata: &'a [u8],
    /// Full legacy v2 ciphertext, including the v2 commitment record.
    pub payload: &'a [u8],
}

pub struct VerifiedLegacyV2Content {
    pub manifest: BundleManifest,
    pub manifest_bytes: Vec<u8>,
    pub archive_hash: [u8; 32],
    pub content_ciphertext_len: usize,
}

/// Verify a legacy v2 payload in its original commitment context. The v2
/// commitment is checked with the existing paste ID and manifest-hash
/// context; it is never reinterpreted as a capsule commitment.
pub fn verify_legacy_v2_content(
    source: &LegacyV2CapsuleSource<'_>,
    content_key: &[u8; 32],
) -> Result<VerifiedLegacyV2Content, CapsuleError> {
    if source.paste_id.is_empty() || source.paste_id.len() > u16::MAX as usize {
        return Err(CapsuleError::InvalidCommitment);
    }
    if source.total_chunks == 0 || source.nonce.len() != source.cipher.nonce_len() {
        return Err(CapsuleError::InvalidHeader(
            "invalid legacy v2 frame parameters".to_string(),
        ));
    }
    let manifest_bytes = decrypt_metadata(content_key, source.encrypted_metadata)
        .map_err(CapsuleError::InvalidMetadata)?;
    let manifest = decode_manifest(&manifest_bytes)?;
    validate_manifest(&manifest)?;
    let expected_chunks = content_chunk_count(manifest.archive_size)?;
    if expected_chunks != source.total_chunks {
        return Err(CapsuleError::InvalidMetadata(
            "manifest chunk count does not match legacy header".to_string(),
        ));
    }
    let archive_size = usize::try_from(manifest.archive_size)
        .map_err(|_| CapsuleError::InvalidMetadata("archive is too large".to_string()))?;
    let content_ciphertext_len = get_ciphertext_size(archive_size);
    let commitment_len = v2_commitment_ciphertext_len(source.paste_id.len());
    let expected_len = content_ciphertext_len
        .checked_add(commitment_len)
        .ok_or(CapsuleError::InvalidCommitment)?;
    if source.payload.len() != expected_len {
        return Err(CapsuleError::InvalidCommitment);
    }
    let legacy_manifest_hash = blake3_digest(&manifest_bytes)
        .map_err(|error| CapsuleError::Integrity(error.to_string()))?;
    let cipher = ContentCipherKind::from(source.cipher);
    let archive_hash = verify_v2_commitment(
        cipher,
        content_key,
        source.nonce,
        &source.payload[content_ciphertext_len..],
        V2CommitmentContext {
            paste_id: source.paste_id,
            total_chunks: source.total_chunks,
            archive_len: manifest.archive_size,
            manifest_hash: &legacy_manifest_hash,
        },
    )
    .map_err(|_| CapsuleError::InvalidCommitment)?;
    Ok(VerifiedLegacyV2Content {
        manifest,
        manifest_bytes,
        archive_hash,
        content_ciphertext_len,
    })
}

/// Import a legacy v2 paste into a capsule without re-encrypting content
/// ciphertext or metadata. A new random content ID and fresh capsule
/// commitment are generated; the legacy v2 commitment context is verified
/// first and then replaced.
pub fn import_legacy_v2_to_capsule(
    source: &LegacyV2CapsuleSource<'_>,
    content_key: &[u8; 32],
    protections: Vec<ProtectionSpec>,
) -> Result<Vec<u8>, CapsuleError> {
    let verified = verify_legacy_v2_content(source, content_key)?;
    let content_id = random_content_id()?;
    let descriptor = CapsuleDescriptor::for_bundle(
        content_id,
        source.cipher,
        source.nonce.to_vec(),
        &verified.manifest,
    )?;
    let descriptor_bytes = descriptor.encode()?;
    let descriptor_hash_value = descriptor_hash(&descriptor_bytes);
    let keyring = build_keyring(
        &descriptor,
        &descriptor_hash_value,
        content_key,
        protections,
    )?;
    let commitment = seal_capsule_commitment_for_content(
        content_key,
        &descriptor,
        &descriptor_bytes,
        source.encrypted_metadata,
        &verified.manifest_bytes,
        &verified.archive_hash,
    )?;
    assemble_capsule(
        &descriptor,
        &keyring,
        source.encrypted_metadata,
        &source.payload[..verified.content_ciphertext_len],
        &commitment,
    )
}

/// Import a capsule-backed v3 online paste into a local capsule without
/// re-encrypting or re-committing the payload. The canonical descriptor is
/// reconstructed and checked against the commitment's descriptor hash.
pub fn import_online_capsule_v3(
    header: &GetPasteV2Header,
    payload: &[u8],
    content_key: &[u8; 32],
    protections: Vec<ProtectionSpec>,
) -> Result<Vec<u8>, CapsuleError> {
    if header.ciphertext_size != payload.len() as u64
        || payload.len() < CAPSULE_COMMITMENT_RECORD_LEN
    {
        return Err(CapsuleError::InvalidCommitment);
    }
    let split = payload.len() - CAPSULE_COMMITMENT_RECORD_LEN;
    let content_ciphertext = &payload[..split];
    let commitment = &payload[split..];
    let verified = verify_online_capsule_commitment(header, commitment, content_key)?;
    if content_ciphertext.len() as u64 != verified.descriptor.ciphertext_length {
        return Err(CapsuleError::InvalidDescriptor(
            "payload content length does not match capsule descriptor".to_string(),
        ));
    }
    let keyring = build_keyring(
        &verified.descriptor,
        &verified.descriptor_hash,
        content_key,
        protections,
    )?;
    assemble_capsule(
        &verified.descriptor,
        &keyring,
        &verified.encrypted_metadata,
        content_ciphertext,
        commitment,
    )
}

/// Server-side delivery protection. This is deliberately separate from the
/// capsule's on-disk keyring/encryption policy.
pub enum OnlineDeliveryProtection {
    Password { password: String },
    Recipient { recipient: RecipientPublicKey },
}

impl Drop for OnlineDeliveryProtection {
    fn drop(&mut self) {
        if let Self::Password { password } = self {
            use zeroize::Zeroize;
            password.zeroize();
        }
    }
}

/// Server-side delivery policy for exporting a capsule to an online paste.
pub struct OnlineDeliveryPolicy {
    pub protection: OnlineDeliveryProtection,
    pub try_count: u32,
    pub ttl_seconds: u32,
    pub allow_download: bool,
    pub burn_after_read: bool,
}

/// Build a protocol v3 create request for a capsule. The capsule encrypted
/// payload (content ciphertext followed by its capsule commitment) is uploaded
/// unchanged; only a fresh delivery key envelope is created for the server's
/// authentication policy.
pub fn build_online_capsule_request(
    descriptor: &CapsuleDescriptor,
    encrypted_metadata: &[u8],
    content_key: &[u8; 32],
    delivery: &OnlineDeliveryPolicy,
) -> Result<CreatePasteV2Request, CapsuleError> {
    descriptor.validate()?;
    if encrypted_metadata.is_empty() {
        return Err(CapsuleError::InvalidMetadata(
            "encrypted metadata is empty".to_string(),
        ));
    }
    if delivery.ttl_seconds == 0 {
        return Err(CapsuleError::InvalidHeader(
            "delivery TTL must be positive".to_string(),
        ));
    }
    let ciphertext_size = descriptor
        .ciphertext_length
        .checked_add(CAPSULE_COMMITMENT_RECORD_LEN as u64)
        .ok_or_else(|| CapsuleError::InvalidHeader("ciphertext size overflow".to_string()))?;
    let (salt, password_hash, key, recipient, recipient_pub, xwing_ciphertext, try_count) =
        match &delivery.protection {
            OnlineDeliveryProtection::Password { password } => {
                if delivery.try_count == 0 || delivery.try_count > 100 {
                    return Err(CapsuleError::InvalidHeader(
                        "password delivery try count must be between 1 and 100".to_string(),
                    ));
                }
                let setup = encrypt_setup(password, content_key).map_err(CapsuleError::Runtime)?;
                (
                    Some(setup.salt),
                    Some(setup.password_hash),
                    Some(KeyEnvelope {
                        wrap_nonce: setup.wrap_nonce,
                        wrapped_key: setup.wrapped_key,
                    }),
                    None,
                    None,
                    None,
                    Some(delivery.try_count),
                )
            }
            OnlineDeliveryProtection::Recipient { recipient } => {
                recipient.validate()?;
                let recipient_pub = recipient.x25519_public_key.ok_or_else(|| {
                    CapsuleError::InvalidRecipient(
                        "recipient public key is missing the delivery X25519 key".to_string(),
                    )
                })?;
                let (_shared, kem_ciphertext, env_nonce, sealed_cek) =
                    seal_content_key_for_xwing(&recipient.xwing_public_key, content_key)
                        .map_err(CapsuleError::InvalidRecipient)?;
                (
                    None,
                    None,
                    None,
                    Some(RecipientEnvelope {
                        recipient_kid: recipient.kid,
                        ephemeral_pub: [0u8; 32],
                        nonce: env_nonce,
                        sealed_cek,
                    }),
                    Some(recipient_pub),
                    Some(kem_ciphertext),
                    None,
                )
            }
        };
    Ok(CreatePasteV2Request {
        protocol_version: PROTOCOL_VERSION_CAPSULE,
        cipher: descriptor.cipher,
        nonce: descriptor.nonce.clone(),
        salt,
        password_hash,
        key,
        try_count,
        ttl_seconds: Some(delivery.ttl_seconds),
        allow_download: delivery.allow_download,
        burn_after_read: delivery.burn_after_read,
        burn_receipt_hash: if delivery.burn_after_read {
            compute_burn_receipt(content_key)
        } else {
            [0u8; 32]
        },
        recipient,
        recipient_pub,
        xwing_ciphertext,
        total_chunks: descriptor.chunk_count,
        ciphertext_size,
        encrypted_metadata: encrypted_metadata.to_vec(),
    })
}

/// Minimum capsule keyring check used by online export callers before
/// requesting a delivery credential.
pub fn ensure_exportable_keyring(
    descriptor: &CapsuleDescriptor,
    keyring: &Keyring,
) -> Result<(), CapsuleError> {
    let descriptor_bytes = descriptor.encode()?;
    let hash = descriptor_hash(&descriptor_bytes);
    keyring.validate_for_descriptor(descriptor, &hash)
}
