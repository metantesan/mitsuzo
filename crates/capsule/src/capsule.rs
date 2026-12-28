//! High-level capsule validation and in-memory assembly helpers.

use crate::commitment::{
    COMMITMENT_RECORD_LEN, CapsuleCommitmentFields, seal_capsule_commitment,
    verify_capsule_commitment,
};
use crate::descriptor::{
    CapsuleDescriptor, descriptor_hash, manifest_hash, metadata_hash, random_content_id,
};
use crate::error::CapsuleError;
use crate::format::{CapsuleHeader, ParsedCapsulePrefix, encode_prefix, parse_prefix};
use crate::keyring::{CredentialSet, Keyring};
use mitsuzo_bundle::{BundleManifest, decode_manifest, encode_manifest, validate_manifest};
use mitsuzo_core::{blake3_digest, decrypt_metadata, get_ciphertext_size};
use mitsuzo_types::{CAPSULE_COMMITMENT_RECORD_LEN, GetPasteV2Header, PROTOCOL_VERSION_CAPSULE};
use zeroize::Zeroize;

#[derive(Clone)]
pub struct OpenedCapsule {
    pub header: CapsuleHeader,
    pub descriptor: CapsuleDescriptor,
    pub descriptor_bytes: Vec<u8>,
    pub descriptor_hash: [u8; 32],
    pub keyring: Keyring,
    pub encrypted_metadata: Vec<u8>,
    pub manifest: BundleManifest,
    pub manifest_bytes: Vec<u8>,
    pub manifest_hash: [u8; 32],
    pub metadata_hash: [u8; 32],
    pub archive_hash: [u8; 32],
    pub content_key: [u8; 32],
}

impl Drop for OpenedCapsule {
    fn drop(&mut self) {
        self.content_key.zeroize();
    }
}

pub struct VerifiedOnlineCapsule {
    pub descriptor: CapsuleDescriptor,
    pub descriptor_bytes: Vec<u8>,
    pub descriptor_hash: [u8; 32],
    pub encrypted_metadata: Vec<u8>,
    pub manifest: BundleManifest,
    pub manifest_bytes: Vec<u8>,
    pub manifest_hash: [u8; 32],
    pub metadata_hash: [u8; 32],
    pub archive_hash: [u8; 32],
}

/// Create or recreate the descriptor for a bundle with a fresh immutable
/// random content ID.
pub fn new_capsule_descriptor(
    cipher: mitsuzo_types::CipherSuite,
    nonce: Vec<u8>,
    manifest: &BundleManifest,
) -> Result<(CapsuleDescriptor, Vec<u8>, [u8; 32]), CapsuleError> {
    let content_id = random_content_id()?;
    let descriptor = CapsuleDescriptor::for_bundle(content_id, cipher, nonce, manifest)?;
    let encoded = descriptor.encode()?;
    let hash = descriptor_hash(&encoded);
    Ok((descriptor, encoded, hash))
}

/// Seal a final capsule commitment for a content descriptor and encoded
/// bundle manifest. Always uses a fresh commitment nonce.
pub fn seal_capsule_commitment_for_content(
    content_key: &[u8; 32],
    descriptor: &CapsuleDescriptor,
    descriptor_bytes: &[u8],
    encrypted_metadata: &[u8],
    manifest_bytes: &[u8],
    archive_hash: &[u8; 32],
) -> Result<Vec<u8>, CapsuleError> {
    descriptor.validate()?;
    if descriptor.encode()? != descriptor_bytes {
        return Err(CapsuleError::InvalidDescriptor(
            "descriptor bytes do not match canonical descriptor encoding".to_string(),
        ));
    }
    let manifest = decode_manifest(manifest_bytes)?;
    validate_manifest(&manifest)?;
    descriptor.validate_against_manifest(&manifest)?;
    let fields = CapsuleCommitmentFields {
        content_id: descriptor.content_id,
        total_chunks: descriptor.chunk_count,
        archive_len: manifest.archive_size,
        descriptor_hash: descriptor_hash(descriptor_bytes),
        metadata_hash: metadata_hash(encrypted_metadata)?,
        manifest_hash: manifest_hash(manifest_bytes)?,
        archive_hash: *archive_hash,
    };
    seal_capsule_commitment(content_key, &fields)
}

/// Verify the final commitment and encrypted metadata for a local capsule
/// prefix and commitment record, returning authenticated metadata and the
/// expected archive hash.
pub fn open_prefix_with_commitment(
    parsed: &ParsedCapsulePrefix,
    commitment_record: &[u8],
    credentials: &CredentialSet,
) -> Result<OpenedCapsule, CapsuleError> {
    parsed.descriptor.validate()?;
    if parsed.encrypted_metadata.is_empty() {
        return Err(CapsuleError::InvalidMetadata(
            "encrypted metadata is empty".to_string(),
        ));
    }
    if parsed.header.content_ciphertext_length()? != parsed.descriptor.ciphertext_length {
        return Err(CapsuleError::InvalidDescriptor(
            "header payload length does not match descriptor".to_string(),
        ));
    }
    let content_key = parsed.keyring.open_content_key(credentials)?;
    let opened = verify_manifest_from_commitment(
        &content_key,
        parsed.descriptor.clone(),
        parsed.descriptor_bytes.clone(),
        parsed.descriptor_hash,
        parsed.encrypted_metadata.clone(),
        commitment_record,
    )?;
    Ok(OpenedCapsule {
        header: parsed.header,
        descriptor: opened.descriptor,
        descriptor_bytes: opened.descriptor_bytes,
        descriptor_hash: opened.descriptor_hash,
        keyring: parsed.keyring.clone(),
        encrypted_metadata: opened.encrypted_metadata,
        manifest: opened.manifest,
        manifest_bytes: opened.manifest_bytes,
        manifest_hash: opened.manifest_hash,
        metadata_hash: opened.metadata_hash,
        archive_hash: opened.archive_hash,
        content_key,
    })
}

#[allow(clippy::too_many_arguments)]
fn verify_manifest_from_commitment(
    content_key: &[u8; 32],
    descriptor: CapsuleDescriptor,
    descriptor_bytes: Vec<u8>,
    expected_descriptor_hash: [u8; 32],
    encrypted_metadata: Vec<u8>,
    commitment_record: &[u8],
) -> Result<VerifiedOnlineCapsule, CapsuleError> {
    let fields = verify_capsule_commitment(content_key, commitment_record)?;
    let metadata_hash_value = metadata_hash(&encrypted_metadata)?;
    if metadata_hash_value != fields.metadata_hash {
        return Err(CapsuleError::InvalidCommitment);
    }
    let mut manifest_bytes = decrypt_metadata(content_key, &encrypted_metadata)
        .map_err(CapsuleError::InvalidMetadata)?;
    let manifest_result = (|| -> Result<VerifiedOnlineCapsule, CapsuleError> {
        let manifest = decode_manifest(&manifest_bytes)?;
        validate_manifest(&manifest)?;
        let manifest_hash_value = manifest_hash(&manifest_bytes)?;
        let descriptor_hash_value = descriptor_hash(&descriptor_bytes);
        if fields.content_id != descriptor.content_id
            || fields.total_chunks != descriptor.chunk_count
            || fields.archive_len != manifest.archive_size
            || fields.descriptor_hash != descriptor_hash_value
            || descriptor_hash_value != expected_descriptor_hash
            || fields.manifest_hash != manifest_hash_value
        {
            return Err(CapsuleError::InvalidCommitment);
        }
        descriptor.validate_against_manifest(&manifest)?;
        Ok(VerifiedOnlineCapsule {
            descriptor: descriptor.clone(),
            descriptor_bytes: descriptor_bytes.clone(),
            descriptor_hash: descriptor_hash_value,
            encrypted_metadata: encrypted_metadata.clone(),
            manifest,
            manifest_bytes: manifest_bytes.clone(),
            manifest_hash: manifest_hash_value,
            metadata_hash: metadata_hash_value,
            archive_hash: fields.archive_hash,
        })
    })();
    if manifest_result.is_err() {
        manifest_bytes.zeroize();
    }
    manifest_result
}

/// Verify a capsule-backed v3 online paste header commitment and metadata.
/// `commitment_record` is the final 206 bytes of the encrypted payload.
pub fn verify_online_capsule_commitment(
    header: &GetPasteV2Header,
    commitment_record: &[u8],
    content_key: &[u8; 32],
) -> Result<VerifiedOnlineCapsule, CapsuleError> {
    if header.protocol_version != PROTOCOL_VERSION_CAPSULE {
        return Err(CapsuleError::InvalidHeader(
            "not a capsule protocol v3 paste".to_string(),
        ));
    }
    if header.nonce.len() != header.cipher.nonce_len() {
        return Err(CapsuleError::InvalidHeader(
            "nonce length does not match cipher suite".to_string(),
        ));
    }
    if header.total_chunks == 0 {
        return Err(CapsuleError::InvalidHeader(
            "total chunks must be greater than zero".to_string(),
        ));
    }
    if commitment_record.len() != CAPSULE_COMMITMENT_RECORD_LEN {
        return Err(CapsuleError::InvalidCommitment);
    }
    let fields = verify_capsule_commitment(content_key, commitment_record)?;
    let metadata_hash_value = metadata_hash(&header.encrypted_metadata)?;
    if metadata_hash_value != fields.metadata_hash {
        return Err(CapsuleError::InvalidCommitment);
    }
    let manifest_bytes = decrypt_metadata(content_key, &header.encrypted_metadata)
        .map_err(CapsuleError::InvalidMetadata)?;
    let manifest = decode_manifest(&manifest_bytes)?;
    validate_manifest(&manifest)?;
    let manifest_hash_value = manifest_hash(&manifest_bytes)?;
    let archive_size = usize::try_from(manifest.archive_size)
        .map_err(|_| CapsuleError::InvalidDescriptor("archive is too large".to_string()))?;
    let content_ciphertext_length = get_ciphertext_size(archive_size) as u64;
    if header.ciphertext_size
        != content_ciphertext_length
            .checked_add(CAPSULE_COMMITMENT_RECORD_LEN as u64)
            .ok_or_else(|| CapsuleError::InvalidHeader("ciphertext size overflow".to_string()))?
    {
        return Err(CapsuleError::InvalidCommitment);
    }
    let descriptor = CapsuleDescriptor::from_online_fields(
        fields.content_id,
        header.cipher,
        header.nonce.clone(),
        header.total_chunks,
        manifest.archive_size,
    )?;
    let descriptor_bytes = descriptor.encode()?;
    let descriptor_hash_value = descriptor_hash(&descriptor_bytes);
    if fields.total_chunks != descriptor.chunk_count
        || fields.archive_len != manifest.archive_size
        || fields.descriptor_hash != descriptor_hash_value
        || fields.manifest_hash != manifest_hash_value
    {
        return Err(CapsuleError::InvalidCommitment);
    }
    descriptor.validate_against_manifest(&manifest)?;
    Ok(VerifiedOnlineCapsule {
        descriptor,
        descriptor_bytes,
        descriptor_hash: descriptor_hash_value,
        encrypted_metadata: header.encrypted_metadata.clone(),
        manifest,
        manifest_bytes,
        manifest_hash: manifest_hash_value,
        metadata_hash: metadata_hash_value,
        archive_hash: fields.archive_hash,
    })
}

/// Parse a complete in-memory `.mitsu` capsule, returning validated prefix
/// sections and borrowed content ciphertext/commitment slices.
pub struct ParsedCapsule<'a> {
    pub prefix: ParsedCapsulePrefix,
    pub content_ciphertext: &'a [u8],
    pub commitment: &'a [u8],
}

pub fn parse_capsule(bytes: &[u8]) -> Result<ParsedCapsule<'_>, CapsuleError> {
    let prefix = parse_prefix(bytes)?;
    let file_len = u64::try_from(bytes.len())
        .map_err(|_| CapsuleError::InvalidHeader("file length overflow".to_string()))?;
    prefix.header.validate_file_length(file_len)?;
    let payload = &bytes[prefix.prefix_len..];
    if payload.len() as u64 != prefix.header.payload_length {
        return Err(CapsuleError::InvalidHeader(
            "payload length mismatch".to_string(),
        ));
    }
    if payload.len() < COMMITMENT_RECORD_LEN {
        return Err(CapsuleError::InvalidCommitment);
    }
    let split = payload.len() - COMMITMENT_RECORD_LEN;
    let content_ciphertext = &payload[..split];
    let commitment = &payload[split..];
    if content_ciphertext.len() as u64 != prefix.descriptor.ciphertext_length {
        return Err(CapsuleError::InvalidDescriptor(
            "content ciphertext length mismatch".to_string(),
        ));
    }
    Ok(ParsedCapsule {
        prefix,
        content_ciphertext,
        commitment,
    })
}

/// Assemble an in-memory capsule from validated sections. Payload bytes are
/// copied unchanged; callers that need bounded memory use the prefix/section
/// primitives directly and stream the payload separately.
pub fn assemble_capsule(
    descriptor: &CapsuleDescriptor,
    keyring: &Keyring,
    encrypted_metadata: &[u8],
    content_ciphertext: &[u8],
    commitment_record: &[u8],
) -> Result<Vec<u8>, CapsuleError> {
    descriptor.validate()?;
    if content_ciphertext.len() as u64 != descriptor.ciphertext_length {
        return Err(CapsuleError::InvalidDescriptor(
            "content ciphertext length mismatch".to_string(),
        ));
    }
    if commitment_record.len() != COMMITMENT_RECORD_LEN {
        return Err(CapsuleError::InvalidCommitment);
    }
    let descriptor_bytes = descriptor.encode()?;
    let descriptor_hash_value = descriptor_hash(&descriptor_bytes);
    keyring.validate_for_descriptor(descriptor, &descriptor_hash_value)?;
    let prefix = encode_prefix(
        descriptor,
        keyring,
        encrypted_metadata,
        descriptor.ciphertext_length,
    )?;
    let mut out =
        Vec::with_capacity(prefix.len() + content_ciphertext.len() + commitment_record.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(content_ciphertext);
    out.extend_from_slice(commitment_record);
    Ok(out)
}

/// Compute the deterministic canonical manifest bytes for a manifest.
pub fn encode_bundle_manifest(manifest: &BundleManifest) -> Result<Vec<u8>, CapsuleError> {
    validate_manifest(manifest)?;
    Ok(encode_manifest(manifest)?)
}

/// Compute the bare legacy/v2 manifest hash used by existing paste
/// commitment contexts. Capsule commitments use the domain-separated
/// `manifest_hash` helper above.
pub fn legacy_manifest_hash(manifest_bytes: &[u8]) -> Result<[u8; 32], CapsuleError> {
    blake3_digest(manifest_bytes).map_err(|error| CapsuleError::Integrity(error.to_string()))
}
