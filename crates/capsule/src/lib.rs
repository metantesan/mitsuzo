//! Mitsuzo capsule format v1 (`.mitsu`, magic `MITSUCAP`).
//!
//! A capsule separates:
//! - an immutable public content descriptor,
//! - a mutable authenticated keyring with versioned protection schemes,
//! - existing core encrypted metadata (bundle manifest),
//! - encrypted bundle payload,
//! - a fixed-size final content commitment.
//!
//! The crate is platform-independent and reuses `mitsuzo-core` and
//! `mitsuzo-bundle` primitives without adding new cryptographic primitives.

mod capsule;
mod commitment;
mod descriptor;
mod error;
mod format;
mod keyring;
mod online;
mod recipient;

pub use capsule::{
    OpenedCapsule, ParsedCapsule, VerifiedOnlineCapsule, assemble_capsule, encode_bundle_manifest,
    legacy_manifest_hash, new_capsule_descriptor, open_prefix_with_commitment, parse_capsule,
    seal_capsule_commitment_for_content, verify_online_capsule_commitment,
};
pub use commitment::{
    COMMITMENT_MAGIC, COMMITMENT_RECORD_LEN, COMMITMENT_VERSION, CapsuleCommitmentFields,
    commitment_record_is_well_formed, seal_capsule_commitment, verify_capsule_commitment,
};
pub use descriptor::{
    CAPSULE_CHUNK_SIZE, CONTENT_FRAMING_VERSION, CapsuleDescriptor, content_chunk_count,
    descriptor_hash, manifest_hash, metadata_hash, random_content_id,
};
pub use error::CapsuleError;
pub use format::{
    CAPSULE_EXTENSION, CAPSULE_FALLBACK_MIME_TYPE, CAPSULE_FORMAT_VERSION, CAPSULE_HEADER_LEN,
    CAPSULE_MAGIC, CAPSULE_MIME_TYPE, CapsuleHeader, ParsedCapsulePrefix, encode_envelope,
    encode_prefix, parse_prefix,
};
pub use keyring::{
    CredentialSet, KEYRING_MAGIC, KEYRING_VERSION, KeySlot, KeySlotInfo, Keyring, MAX_HINT_LEN,
    MAX_KEY_SLOTS, MAX_PASSWORD_LEN, ProtectionSpec, SLOT_SCHEME_PASSWORD,
    SLOT_SCHEME_RECIPIENT_XWING, SLOT_SCHEME_RECIPIENT_XWING_PASSWORD, SealedPrivateHint,
    build_keyring,
};
pub use online::{
    LegacyV2CapsuleSource, OnlineDeliveryPolicy, OnlineDeliveryProtection, VerifiedLegacyV2Content,
    build_online_capsule_request, ensure_exportable_keyring, import_legacy_v2_to_capsule,
    import_online_capsule_v3, verify_legacy_v2_content,
};
pub use recipient::{RECIPIENT_FILE_FORMAT, RECIPIENT_FILE_VERSION, RecipientPublicKey};
