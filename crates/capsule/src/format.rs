//! Fixed capsule container prefix and envelope framing.
//!
//! Container layout:
//! - 32-byte little-endian prefix:
//!   magic(8) || version u16 || flags u16 || envelope_length u32 ||
//!   metadata_length u64 || payload_length u64
//! - public envelope: descriptor_length u32 || descriptor ||
//!   keyring_length u32 || keyring
//! - encrypted metadata (existing core metadata envelope)
//! - encrypted payload: content ciphertext || final commitment
//!
//! The encrypted payload length in the header includes the fixed-size final
//! commitment record.

use crate::descriptor::CapsuleDescriptor;
use crate::error::CapsuleError;
use crate::keyring::Keyring;
use mitsuzo_core::MAX_ENCRYPTED_METADATA_LEN;
use mitsuzo_types::CAPSULE_COMMITMENT_RECORD_LEN;

pub const CAPSULE_EXTENSION: &str = "mitsu";
pub const CAPSULE_MIME_TYPE: &str = "application/vnd.mitsuzo.capsule";
pub const CAPSULE_FALLBACK_MIME_TYPE: &str = "application/octet-stream";
pub const CAPSULE_MAGIC: [u8; 8] = *b"MITSUCAP";
pub const CAPSULE_FORMAT_VERSION: u16 = 1;
pub const CAPSULE_HEADER_LEN: usize = 32;
const MAX_ENVELOPE_LEN: usize = 8 * 1024 * 1024;
const MAX_METADATA_LEN: u64 = (MAX_ENCRYPTED_METADATA_LEN + 50) as u64;
const MAX_SLOTS: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CapsuleHeader {
    pub version: u16,
    pub flags: u16,
    pub envelope_length: u32,
    pub metadata_length: u64,
    pub payload_length: u64,
}

impl CapsuleHeader {
    pub fn encode(&self) -> [u8; CAPSULE_HEADER_LEN] {
        let mut out = [0u8; CAPSULE_HEADER_LEN];
        out[..8].copy_from_slice(&CAPSULE_MAGIC);
        out[8..10].copy_from_slice(&self.version.to_le_bytes());
        out[10..12].copy_from_slice(&self.flags.to_le_bytes());
        out[12..16].copy_from_slice(&self.envelope_length.to_le_bytes());
        out[16..24].copy_from_slice(&self.metadata_length.to_le_bytes());
        out[24..32].copy_from_slice(&self.payload_length.to_le_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CapsuleError> {
        if bytes.len() < CAPSULE_HEADER_LEN {
            return Err(CapsuleError::InvalidHeader(
                "input is shorter than the fixed 32-byte prefix".to_string(),
            ));
        }
        if bytes[..8] != CAPSULE_MAGIC {
            return Err(CapsuleError::InvalidMagic);
        }
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        if version != CAPSULE_FORMAT_VERSION {
            return Err(CapsuleError::UnsupportedVersion(version));
        }
        let flags = u16::from_le_bytes([bytes[10], bytes[11]]);
        if flags != 0 {
            return Err(CapsuleError::UnsupportedFlags(flags));
        }
        let header = Self {
            version,
            flags,
            envelope_length: u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
            metadata_length: u64::from_le_bytes(
                bytes[16..24]
                    .try_into()
                    .map_err(|_| CapsuleError::InvalidHeader("metadata length".to_string()))?,
            ),
            payload_length: u64::from_le_bytes(
                bytes[24..32]
                    .try_into()
                    .map_err(|_| CapsuleError::InvalidHeader("payload length".to_string()))?,
            ),
        };
        header.validate()?;
        Ok(header)
    }

    pub fn validate(&self) -> Result<(), CapsuleError> {
        if self.version != CAPSULE_FORMAT_VERSION {
            return Err(CapsuleError::UnsupportedVersion(self.version));
        }
        if self.flags != 0 {
            return Err(CapsuleError::UnsupportedFlags(self.flags));
        }
        let envelope = self.envelope_length as usize;
        if !(8..=MAX_ENVELOPE_LEN).contains(&envelope) {
            return Err(CapsuleError::InvalidHeader(
                "envelope length is out of bounds".to_string(),
            ));
        }
        if self.metadata_length == 0 || self.metadata_length > MAX_METADATA_LEN {
            return Err(CapsuleError::InvalidHeader(
                "encrypted metadata length is out of bounds".to_string(),
            ));
        }
        if self.payload_length < (CAPSULE_COMMITMENT_RECORD_LEN as u64 + 16) {
            return Err(CapsuleError::InvalidHeader(
                "encrypted payload is too short for content and commitment".to_string(),
            ));
        }
        Ok(())
    }

    pub fn prefix_length(&self) -> Result<usize, CapsuleError> {
        CAPSULE_HEADER_LEN
            .checked_add(self.envelope_length as usize)
            .and_then(|value| {
                usize::try_from(self.metadata_length)
                    .ok()
                    .and_then(|metadata| value.checked_add(metadata))
            })
            .ok_or_else(|| CapsuleError::InvalidHeader("prefix length overflow".to_string()))
    }

    pub fn content_ciphertext_length(&self) -> Result<u64, CapsuleError> {
        self.payload_length
            .checked_sub(CAPSULE_COMMITMENT_RECORD_LEN as u64)
            .ok_or_else(|| {
                CapsuleError::InvalidHeader("payload is shorter than commitment".to_string())
            })
    }

    pub fn total_file_length(&self) -> Result<u64, CapsuleError> {
        let prefix = u64::try_from(self.prefix_length()?)
            .map_err(|_| CapsuleError::InvalidHeader("prefix length overflow".to_string()))?;
        prefix
            .checked_add(self.payload_length)
            .ok_or_else(|| CapsuleError::InvalidHeader("capsule length overflow".to_string()))
    }

    pub fn validate_file_length(&self, file_length: u64) -> Result<(), CapsuleError> {
        let expected = self.total_file_length()?;
        if expected != file_length {
            return Err(CapsuleError::InvalidHeader(format!(
                "file length {file_length} does not match header length {expected}"
            )));
        }
        Ok(())
    }
}

/// Encode the public envelope containing the immutable descriptor and the
/// mutable authenticated keyring.
pub fn encode_envelope(
    descriptor: &CapsuleDescriptor,
    keyring: &Keyring,
) -> Result<Vec<u8>, CapsuleError> {
    let descriptor_bytes = descriptor.encode()?;
    let keyring_bytes = keyring.encode()?;
    let descriptor_len = u32::try_from(descriptor_bytes.len())
        .map_err(|_| CapsuleError::InvalidDescriptor("descriptor is too large".to_string()))?;
    let keyring_len = u32::try_from(keyring_bytes.len())
        .map_err(|_| CapsuleError::InvalidKeyring("keyring is too large".to_string()))?;
    let total = 4usize
        .checked_add(descriptor_bytes.len())
        .and_then(|value| value.checked_add(4))
        .and_then(|value| value.checked_add(keyring_bytes.len()))
        .ok_or_else(|| CapsuleError::InvalidHeader("envelope length overflow".to_string()))?;
    if total > MAX_ENVELOPE_LEN {
        return Err(CapsuleError::InvalidKeyring(
            "envelope is too large".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&descriptor_len.to_le_bytes());
    out.extend_from_slice(&descriptor_bytes);
    out.extend_from_slice(&keyring_len.to_le_bytes());
    out.extend_from_slice(&keyring_bytes);
    Ok(out)
}

#[derive(Debug, Clone)]
pub struct ParsedCapsulePrefix {
    pub header: CapsuleHeader,
    pub descriptor: CapsuleDescriptor,
    pub descriptor_bytes: Vec<u8>,
    pub descriptor_hash: [u8; 32],
    pub keyring: Keyring,
    pub keyring_bytes: Vec<u8>,
    pub encrypted_metadata: Vec<u8>,
    pub prefix_len: usize,
}

pub fn encode_prefix(
    descriptor: &CapsuleDescriptor,
    keyring: &Keyring,
    encrypted_metadata: &[u8],
    content_ciphertext_length: u64,
) -> Result<Vec<u8>, CapsuleError> {
    descriptor.validate()?;
    let descriptor_bytes = descriptor.encode()?;
    let descriptor_hash = crate::descriptor::descriptor_hash(&descriptor_bytes);
    keyring.validate_for_descriptor(descriptor, &descriptor_hash)?;
    if encrypted_metadata.is_empty() || encrypted_metadata.len() as u64 > MAX_METADATA_LEN {
        return Err(CapsuleError::InvalidMetadata(
            "encrypted metadata length is out of bounds".to_string(),
        ));
    }
    let envelope = encode_envelope(descriptor, keyring)?;
    let payload_length = content_ciphertext_length
        .checked_add(CAPSULE_COMMITMENT_RECORD_LEN as u64)
        .ok_or_else(|| CapsuleError::InvalidHeader("payload length overflow".to_string()))?;
    let header = CapsuleHeader {
        version: CAPSULE_FORMAT_VERSION,
        flags: 0,
        envelope_length: u32::try_from(envelope.len())
            .map_err(|_| CapsuleError::InvalidHeader("envelope is too large".to_string()))?,
        metadata_length: encrypted_metadata.len() as u64,
        payload_length,
    };
    header.validate()?;
    let mut out = Vec::with_capacity(header.prefix_length()?);
    out.extend_from_slice(&header.encode());
    out.extend_from_slice(&envelope);
    out.extend_from_slice(encrypted_metadata);
    Ok(out)
}

/// Parse a complete capsule prefix (the bytes up to and including encrypted
/// metadata). `bytes` may include payload bytes; only the prefix is consumed.
pub fn parse_prefix(bytes: &[u8]) -> Result<ParsedCapsulePrefix, CapsuleError> {
    let header = CapsuleHeader::decode(bytes)?;
    let prefix_len = header.prefix_length()?;
    if bytes.len() < prefix_len {
        return Err(CapsuleError::InvalidHeader(
            "capsule prefix is truncated".to_string(),
        ));
    }
    let envelope_end = CAPSULE_HEADER_LEN + header.envelope_length as usize;
    let envelope = &bytes[CAPSULE_HEADER_LEN..envelope_end];
    if envelope.len() < 8 {
        return Err(CapsuleError::InvalidHeader(
            "envelope is truncated".to_string(),
        ));
    }
    let descriptor_len = u32::from_le_bytes(
        envelope[..4]
            .try_into()
            .map_err(|_| CapsuleError::InvalidHeader("descriptor length".to_string()))?,
    ) as usize;
    let descriptor_start = 4usize;
    let descriptor_end = descriptor_start
        .checked_add(descriptor_len)
        .ok_or_else(|| CapsuleError::InvalidHeader("descriptor length overflow".to_string()))?;
    if descriptor_end + 4 > envelope.len() {
        return Err(CapsuleError::InvalidHeader(
            "descriptor exceeds envelope".to_string(),
        ));
    }
    let descriptor_bytes = &envelope[descriptor_start..descriptor_end];
    let keyring_len = u32::from_le_bytes(
        envelope[descriptor_end..descriptor_end + 4]
            .try_into()
            .map_err(|_| CapsuleError::InvalidHeader("keyring length".to_string()))?,
    ) as usize;
    let keyring_start = descriptor_end + 4;
    let keyring_end = keyring_start
        .checked_add(keyring_len)
        .ok_or_else(|| CapsuleError::InvalidHeader("keyring length overflow".to_string()))?;
    if keyring_end != envelope.len() {
        return Err(CapsuleError::InvalidHeader(
            "keyring length does not fill envelope".to_string(),
        ));
    }

    let descriptor = CapsuleDescriptor::decode(descriptor_bytes)?;
    let descriptor_hash = crate::descriptor::descriptor_hash(descriptor_bytes);
    let keyring_bytes = &envelope[keyring_start..keyring_end];
    let keyring = Keyring::decode(keyring_bytes)?;
    if keyring.slot_count() > MAX_SLOTS {
        return Err(CapsuleError::InvalidKeyring(
            "too many key slots".to_string(),
        ));
    }
    keyring.validate_for_descriptor(&descriptor, &descriptor_hash)?;

    let metadata_start = envelope_end;
    let metadata_end = metadata_start
        .checked_add(header.metadata_length as usize)
        .ok_or_else(|| CapsuleError::InvalidHeader("metadata length overflow".to_string()))?;
    if metadata_end != prefix_len {
        return Err(CapsuleError::InvalidHeader(
            "metadata length does not match prefix".to_string(),
        ));
    }
    let encrypted_metadata = bytes[metadata_start..metadata_end].to_vec();
    if !encrypted_metadata.starts_with(b"MITSUM2\0") {
        return Err(CapsuleError::InvalidMetadata(
            "unsupported encrypted metadata envelope".to_string(),
        ));
    }
    if header.payload_length
        != (descriptor.ciphertext_length + CAPSULE_COMMITMENT_RECORD_LEN as u64)
    {
        return Err(CapsuleError::InvalidDescriptor(
            "payload length does not match descriptor ciphertext length".to_string(),
        ));
    }
    Ok(ParsedCapsulePrefix {
        header,
        descriptor,
        descriptor_bytes: descriptor_bytes.to_vec(),
        descriptor_hash,
        keyring,
        keyring_bytes: keyring_bytes.to_vec(),
        encrypted_metadata,
        prefix_len,
    })
}
