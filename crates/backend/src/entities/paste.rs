use sea_orm::entity::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::None)")]
pub enum PasteVersion {
    #[sea_orm(string_value = "argon2id-hkdf-sha256-chacha20poly1305")]
    Argon2idHkdfSha256ChaCha20Poly1305,
    #[sea_orm(string_value = "argon2id-hkdf-sha256-xchacha20poly1305")]
    Argon2idHkdfSha256XChaCha20Poly1305,
    #[sea_orm(string_value = "x25519-hkdf-sha256-chacha20poly1305")]
    X25519HkdfSha256ChaCha20Poly1305,
    #[sea_orm(string_value = "x25519-hkdf-sha256-xchacha20poly1305")]
    X25519HkdfSha256XChaCha20Poly1305,
    #[sea_orm(string_value = "xwing-hkdf-sha256-chacha20poly1305")]
    XWingHkdfSha256ChaCha20Poly1305,
    #[sea_orm(string_value = "xwing-hkdf-sha256-xchacha20poly1305")]
    XWingHkdfSha256XChaCha20Poly1305,
    #[sea_orm(string_value = "argon2id-hkdf-sha256-chacha20poly1305-blake3")]
    Argon2idHkdfSha256ChaCha20Poly1305Blake3,
    #[sea_orm(string_value = "argon2id-hkdf-sha256-xchacha20poly1305-blake3")]
    Argon2idHkdfSha256XChaCha20Poly1305Blake3,
    #[sea_orm(string_value = "xwing-hkdf-sha256-chacha20poly1305-blake3")]
    XWingHkdfSha256ChaCha20Poly1305Blake3,
    #[sea_orm(string_value = "xwing-hkdf-sha256-xchacha20poly1305-blake3")]
    XWingHkdfSha256XChaCha20Poly1305Blake3,
    #[sea_orm(string_value = "v2-argon2id-hkdf-sha256-chacha20poly1305-encrypted-bundle")]
    V2Argon2idHkdfSha256ChaCha20Poly1305EncryptedBundle,
    #[sea_orm(string_value = "v2-argon2id-hkdf-sha256-xchacha20poly1305-encrypted-bundle")]
    V2Argon2idHkdfSha256XChaCha20Poly1305EncryptedBundle,
    #[sea_orm(string_value = "v2-xwing-hkdf-sha256-chacha20poly1305-encrypted-bundle")]
    V2XWingHkdfSha256ChaCha20Poly1305EncryptedBundle,
    #[sea_orm(string_value = "v2-xwing-hkdf-sha256-xchacha20poly1305-encrypted-bundle")]
    V2XWingHkdfSha256XChaCha20Poly1305EncryptedBundle,
    #[sea_orm(string_value = "v3-capsule-argon2id-hkdf-sha256-chacha20poly1305")]
    V3CapsuleArgon2idHkdfSha256ChaCha20Poly1305,
    #[sea_orm(string_value = "v3-capsule-argon2id-hkdf-sha256-xchacha20poly1305")]
    V3CapsuleArgon2idHkdfSha256XChaCha20Poly1305,
    #[sea_orm(string_value = "v3-capsule-xwing-hkdf-sha256-chacha20poly1305")]
    V3CapsuleXWingHkdfSha256ChaCha20Poly1305,
    #[sea_orm(string_value = "v3-capsule-xwing-hkdf-sha256-xchacha20poly1305")]
    V3CapsuleXWingHkdfSha256XChaCha20Poly1305,
}

impl PasteVersion {
    pub fn is_encrypted_bundle(&self) -> bool {
        matches!(
            self,
            Self::V2Argon2idHkdfSha256ChaCha20Poly1305EncryptedBundle
                | Self::V2Argon2idHkdfSha256XChaCha20Poly1305EncryptedBundle
                | Self::V2XWingHkdfSha256ChaCha20Poly1305EncryptedBundle
                | Self::V2XWingHkdfSha256XChaCha20Poly1305EncryptedBundle
                | Self::V3CapsuleArgon2idHkdfSha256ChaCha20Poly1305
                | Self::V3CapsuleArgon2idHkdfSha256XChaCha20Poly1305
                | Self::V3CapsuleXWingHkdfSha256ChaCha20Poly1305
                | Self::V3CapsuleXWingHkdfSha256XChaCha20Poly1305
        )
    }

    pub fn is_capsule_paste(&self) -> bool {
        matches!(
            self,
            Self::V3CapsuleArgon2idHkdfSha256ChaCha20Poly1305
                | Self::V3CapsuleArgon2idHkdfSha256XChaCha20Poly1305
                | Self::V3CapsuleXWingHkdfSha256ChaCha20Poly1305
                | Self::V3CapsuleXWingHkdfSha256XChaCha20Poly1305
        )
    }

    pub fn cipher_suite(&self) -> Option<mitsuzo_types::CipherSuite> {
        match self {
            Self::V2Argon2idHkdfSha256ChaCha20Poly1305EncryptedBundle
            | Self::V2XWingHkdfSha256ChaCha20Poly1305EncryptedBundle
            | Self::V3CapsuleArgon2idHkdfSha256ChaCha20Poly1305
            | Self::V3CapsuleXWingHkdfSha256ChaCha20Poly1305 => {
                Some(mitsuzo_types::CipherSuite::ChaCha20Poly1305)
            }
            Self::V2Argon2idHkdfSha256XChaCha20Poly1305EncryptedBundle
            | Self::V2XWingHkdfSha256XChaCha20Poly1305EncryptedBundle
            | Self::V3CapsuleArgon2idHkdfSha256XChaCha20Poly1305
            | Self::V3CapsuleXWingHkdfSha256XChaCha20Poly1305 => {
                Some(mitsuzo_types::CipherSuite::XChaCha20Poly1305)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, EnumIter, DeriveActiveEnum)]
#[sea_orm(rs_type = "String", db_type = "String(StringLen::None)")]
pub enum PasteState {
    #[sea_orm(string_value = "uploading")]
    Uploading,
    #[sea_orm(string_value = "finalized")]
    Finalized,
    /// Legacy storage had no durable completion signal at a full transport-chunk boundary.
    #[sea_orm(string_value = "legacy-ready")]
    LegacyReady,
    #[sea_orm(string_value = "deleting")]
    Deleting,
}

#[derive(Clone, Debug, PartialEq, DeriveEntityModel)]
#[sea_orm(table_name = "pastes")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: String,
    pub uid: String,
    pub version: PasteVersion,
    pub try_count: i32,
    pub expiration_timestamp: i64,
    pub data_type: Vec<u8>,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub total_chunks: i32,
    pub received_chunks: i32,
    pub allow_download: bool,
    pub burn_after_read: bool,
    pub recipient_pub: Option<Vec<u8>>,
    pub recipient_kid: Option<Vec<u8>>,
    pub burn_receipt_hash: Vec<u8>,
    pub burned: bool,
    /// SHA-256 of the per-paste upload token. `None` for legacy rows.
    pub upload_token_hash: Option<Vec<u8>>,
    pub state: PasteState,
    pub storage_reconciled: bool,
    pub content_nonce: Option<Vec<u8>>,
    /// Encrypted v2 metadata blob. Never contains plaintext file metadata.
    pub encrypted_metadata: Option<Vec<u8>>,
    /// Exact encrypted content payload size for v2 pastes.
    pub expected_size: Option<i64>,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}
impl ActiveModelBehavior for ActiveModel {}
