//! Immutable public content descriptor. It contains no private file names,
//! paths, MIME types, or manifest contents.

use crate::error::CapsuleError;
use mitsuzo_bundle::{BUNDLE_FORMAT_VERSION, BundleManifest, validate_manifest};
use mitsuzo_core::{blake3_digest, get_ciphertext_size, get_plaintext_size};
use mitsuzo_types::CipherSuite;

pub const CONTENT_FRAMING_VERSION: u16 = 1;
pub const CAPSULE_CHUNK_SIZE: u32 = mitsuzo_types::CHUNK_SIZE as u32;
const DESCRIPTOR_DOMAIN: &[u8] = b"mitsuzo-capsule-descriptor-v1";

#[derive(bitcode::Encode, bitcode::Decode, Clone, Debug, PartialEq, Eq)]
pub struct CapsuleDescriptor {
    pub version: u16,
    pub content_id: [u8; 16],
    pub cipher: CipherSuite,
    pub nonce: Vec<u8>,
    /// Explicit content chunk framing version (64 KiB AEAD records).
    pub content_framing_version: u16,
    /// Bundle manifest format version used inside encrypted metadata.
    pub bundle_format_version: u16,
    pub encryption_chunk_size: u32,
    /// Number of content ciphertext chunks, excluding the final commitment.
    pub chunk_count: u32,
    /// Exact content ciphertext length, excluding the final commitment.
    pub ciphertext_length: u64,
    /// Unknown security-critical extensions must be rejected.
    pub extensions: Vec<u16>,
}

impl CapsuleDescriptor {
    pub fn for_bundle(
        content_id: [u8; 16],
        cipher: CipherSuite,
        nonce: Vec<u8>,
        manifest: &BundleManifest,
    ) -> Result<Self, CapsuleError> {
        validate_manifest(manifest)?;
        let archive_size = usize::try_from(manifest.archive_size)
            .map_err(|_| CapsuleError::InvalidDescriptor("archive is too large".to_string()))?;
        let chunk_count = content_chunk_count(manifest.archive_size)?;
        let ciphertext_length = get_ciphertext_size(archive_size) as u64;
        let descriptor = Self {
            version: 1,
            content_id,
            cipher,
            nonce,
            content_framing_version: CONTENT_FRAMING_VERSION,
            bundle_format_version: BUNDLE_FORMAT_VERSION,
            encryption_chunk_size: CAPSULE_CHUNK_SIZE,
            chunk_count,
            ciphertext_length,
            extensions: Vec::new(),
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    /// Reconstruct the canonical descriptor for a capsule delivered through
    /// an online v3 paste, where the capsule envelope itself is not uploaded.
    #[allow(clippy::too_many_arguments)]
    pub fn from_online_fields(
        content_id: [u8; 16],
        cipher: CipherSuite,
        nonce: Vec<u8>,
        total_chunks: u32,
        archive_size: u64,
    ) -> Result<Self, CapsuleError> {
        let archive_size = usize::try_from(archive_size)
            .map_err(|_| CapsuleError::InvalidDescriptor("archive is too large".to_string()))?;
        let descriptor = Self {
            version: 1,
            content_id,
            cipher,
            nonce,
            content_framing_version: CONTENT_FRAMING_VERSION,
            bundle_format_version: BUNDLE_FORMAT_VERSION,
            encryption_chunk_size: CAPSULE_CHUNK_SIZE,
            chunk_count: total_chunks,
            ciphertext_length: get_ciphertext_size(archive_size) as u64,
            extensions: Vec::new(),
        };
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn encode(&self) -> Result<Vec<u8>, CapsuleError> {
        self.validate()?;
        Ok(bitcode::encode(self))
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CapsuleError> {
        if bytes.is_empty() || bytes.len() > 64 * 1024 {
            return Err(CapsuleError::InvalidDescriptor(
                "descriptor length is out of bounds".to_string(),
            ));
        }
        let descriptor: Self = bitcode::decode(bytes)
            .map_err(|error| CapsuleError::InvalidDescriptor(error.to_string()))?;
        descriptor.validate()?;
        Ok(descriptor)
    }

    pub fn validate(&self) -> Result<(), CapsuleError> {
        if self.version != 1 {
            return Err(CapsuleError::InvalidDescriptor(format!(
                "unsupported descriptor version {}",
                self.version
            )));
        }
        if self.content_id == [0u8; 16] {
            return Err(CapsuleError::InvalidDescriptor(
                "content ID must not be all zero".to_string(),
            ));
        }
        if self.content_framing_version != CONTENT_FRAMING_VERSION {
            return Err(CapsuleError::InvalidDescriptor(format!(
                "unsupported content framing version {}",
                self.content_framing_version
            )));
        }
        if self.bundle_format_version != BUNDLE_FORMAT_VERSION {
            return Err(CapsuleError::InvalidDescriptor(format!(
                "unsupported bundle format version {}",
                self.bundle_format_version
            )));
        }
        if self.encryption_chunk_size != CAPSULE_CHUNK_SIZE {
            return Err(CapsuleError::InvalidDescriptor(format!(
                "unsupported encryption chunk size {}",
                self.encryption_chunk_size
            )));
        }
        if self.chunk_count == 0 {
            return Err(CapsuleError::InvalidDescriptor(
                "chunk count must be greater than zero".to_string(),
            ));
        }
        if self.nonce.len() != self.cipher.nonce_len() {
            return Err(CapsuleError::InvalidDescriptor(
                "nonce length does not match cipher suite".to_string(),
            ));
        }
        if !self.extensions.is_empty() {
            return Err(CapsuleError::UnsupportedExtension(self.extensions[0]));
        }
        if self.ciphertext_length < 16 {
            return Err(CapsuleError::InvalidDescriptor(
                "ciphertext length is too short".to_string(),
            ));
        }
        let ciphertext_len = usize::try_from(self.ciphertext_length).map_err(|_| {
            CapsuleError::InvalidDescriptor("ciphertext length does not fit usize".to_string())
        })?;
        let archive_size = get_plaintext_size(self.chunk_count, ciphertext_len)
            .map_err(CapsuleError::InvalidDescriptor)?;
        if archive_size as u64 > 16u64 * 1024 * 1024 * 1024 {
            return Err(CapsuleError::InvalidDescriptor(
                "archive size is out of bounds".to_string(),
            ));
        }
        let expected_chunks = content_chunk_count(archive_size as u64)?;
        if expected_chunks != self.chunk_count {
            return Err(CapsuleError::InvalidDescriptor(
                "chunk count does not match ciphertext length".to_string(),
            ));
        }
        if get_ciphertext_size(archive_size) as u64 != self.ciphertext_length {
            return Err(CapsuleError::InvalidDescriptor(
                "ciphertext length does not match archive size".to_string(),
            ));
        }
        Ok(())
    }

    pub fn validate_against_manifest(&self, manifest: &BundleManifest) -> Result<(), CapsuleError> {
        validate_manifest(manifest)?;
        if self.bundle_format_version != manifest.version {
            return Err(CapsuleError::InvalidDescriptor(
                "descriptor bundle format does not match manifest".to_string(),
            ));
        }
        let expected_chunks = content_chunk_count(manifest.archive_size)?;
        if expected_chunks != self.chunk_count {
            return Err(CapsuleError::InvalidDescriptor(
                "descriptor chunk count does not match manifest".to_string(),
            ));
        }
        let archive_size = usize::try_from(manifest.archive_size)
            .map_err(|_| CapsuleError::InvalidDescriptor("archive is too large".to_string()))?;
        if get_ciphertext_size(archive_size) as u64 != self.ciphertext_length {
            return Err(CapsuleError::InvalidDescriptor(
                "descriptor ciphertext length does not match manifest".to_string(),
            ));
        }
        Ok(())
    }
}

pub fn content_chunk_count(archive_size: u64) -> Result<u32, CapsuleError> {
    if archive_size == 0 {
        return Ok(1);
    }
    u32::try_from(archive_size.div_ceil(mitsuzo_types::CHUNK_SIZE as u64))
        .map_err(|_| CapsuleError::InvalidDescriptor("too many content chunks".to_string()))
}

pub fn descriptor_hash(descriptor_bytes: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(DESCRIPTOR_DOMAIN.len() + descriptor_bytes.len());
    input.extend_from_slice(DESCRIPTOR_DOMAIN);
    input.extend_from_slice(descriptor_bytes);
    blake3_digest(&input).unwrap_or([0u8; 32])
}

pub fn metadata_hash(encrypted_metadata: &[u8]) -> Result<[u8; 32], CapsuleError> {
    let mut input = Vec::with_capacity(28 + encrypted_metadata.len());
    input.extend_from_slice(b"mitsuzo-capsule-metadata-v1");
    input.extend_from_slice(encrypted_metadata);
    blake3_digest(&input).map_err(|error| CapsuleError::Integrity(error.to_string()))
}

pub fn manifest_hash(manifest_bytes: &[u8]) -> Result<[u8; 32], CapsuleError> {
    let mut input = Vec::with_capacity(29 + manifest_bytes.len());
    input.extend_from_slice(b"mitsuzo-capsule-manifest-v1\n");
    input.extend_from_slice(manifest_bytes);
    blake3_digest(&input).map_err(|error| CapsuleError::Integrity(error.to_string()))
}

pub fn random_content_id() -> Result<[u8; 16], CapsuleError> {
    for _ in 0..8 {
        let mut id = [0u8; 16];
        getrandom::fill(&mut id)
            .map_err(|error| CapsuleError::Runtime(format!("randomness unavailable: {error}")))?;
        if id != [0u8; 16] {
            return Ok(id);
        }
    }
    Err(CapsuleError::Runtime(
        "could not generate a non-zero content ID".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptor_rejects_unknown_extensions_and_bad_chunk_counts() {
        let manifest = BundleManifest {
            version: BUNDLE_FORMAT_VERSION,
            kind: mitsuzo_bundle::BundleKind::Text,
            directories: Vec::new(),
            files: vec![mitsuzo_bundle::BundleFile {
                path: "a.txt".to_string(),
                size: 3,
                hash: blake3_digest(b"abc").unwrap(),
                content_type: "text/plain".to_string(),
                extents: vec![mitsuzo_bundle::FileExtent {
                    file_offset: 0,
                    block_index: 0,
                    block_offset: 0,
                    length: 3,
                }],
            }],
            blocks: vec![mitsuzo_bundle::BundleBlock {
                index: 0,
                compression: mitsuzo_bundle::CompressionKind::None,
                uncompressed_size: 3,
                compressed_size: 3,
            }],
            total_uncompressed_size: 3,
            archive_size: 3,
        };
        let mut descriptor = CapsuleDescriptor::for_bundle(
            [7u8; 16],
            CipherSuite::XChaCha20Poly1305,
            vec![1u8; 24],
            &manifest,
        )
        .unwrap();
        descriptor.extensions.push(9);
        assert_eq!(
            descriptor.validate(),
            Err(CapsuleError::UnsupportedExtension(9))
        );
        let mut descriptor = CapsuleDescriptor::for_bundle(
            [7u8; 16],
            CipherSuite::XChaCha20Poly1305,
            vec![1u8; 24],
            &manifest,
        )
        .unwrap();
        descriptor.chunk_count = 2;
        assert!(descriptor.validate().is_err());
    }
}
