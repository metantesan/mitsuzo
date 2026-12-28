use serde::{Deserialize, Serialize};

/// Header carrying a short-lived password download credential for range requests.
pub const DOWNLOAD_TOKEN_HEADER: &str = "x-download-token";
pub const CHUNK_SIZE: usize = 65536;
pub const UPLOAD_CHUNK_SIZE: usize = 16_777_216;
pub const MAX_PASTE_SIZE: usize = 1_073_741_824;

/// Prefix for the extended paste wire format. Legacy frames never use it.
pub const XCHACHA_FORMAT_MARKER: &[u8; 8] = b"MITSUXC1";
/// Prefix for versioned recipient pastes using an X-Wing KEM envelope.
pub const XWING_FORMAT_MARKER: &[u8; 8] = b"MITSUPQ1";
/// Explicit marker for files carrying an authenticated end-of-file record.
pub const BLAKE3_FORMAT_MARKER: &[u8; 8] = b"MITSUBL3";
/// 92-byte commitment plus the 16-byte AEAD tag for six-digit paste IDs.
pub const BLAKE3_COMMITMENT_CIPHERTEXT_LEN: usize = 108;

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct Blake3CreatePasteRequest {
    pub header: CreatePasteHeader,
    pub xwing_ciphertext: Option<Vec<u8>>,
    pub xchacha_nonce: Option<[u8; 24]>,
}

pub fn encode_blake3_create(request: &Blake3CreatePasteRequest) -> Vec<u8> {
    let encoded = bitcode::encode(request);
    let mut result = Vec::with_capacity(8 + encoded.len());
    result.extend_from_slice(BLAKE3_FORMAT_MARKER);
    result.extend_from_slice(&encoded);
    result
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct XWingCreatePasteRequest {
    pub header: CreatePasteHeader,
    pub xwing_ciphertext: Vec<u8>,
    pub xchacha_nonce: Option<[u8; 24]>,
}

pub fn encode_xwing_create(request: &XWingCreatePasteRequest) -> Vec<u8> {
    let encoded = bitcode::encode(request);
    let mut result = Vec::with_capacity(8 + encoded.len());
    result.extend_from_slice(XWING_FORMAT_MARKER);
    result.extend_from_slice(&encoded);
    result
}

/// Encode an XChaCha create request while keeping the legacy header unchanged.
pub fn encode_xchacha_create(header: &CreatePasteHeader, nonce: &[u8; 24]) -> Vec<u8> {
    let encoded = bitcode::encode(header);
    let mut result = Vec::with_capacity(32 + encoded.len());
    result.extend_from_slice(XCHACHA_FORMAT_MARKER);
    result.extend_from_slice(nonce);
    result.extend_from_slice(&encoded);
    result
}

/// Serde support for 48-byte arrays (serde only implements arrays up to 32).
mod serde_bytes_48 {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(v: &[u8; 48], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 48], D::Error> {
        let v = Vec::<u8>::deserialize(d)?;
        let len = v.len();
        v.try_into()
            .map_err(|_| serde::de::Error::invalid_length(len, &"48 bytes"))
    }
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub enum DataType {
    Text,
    File,
    /// Coarse hint for v2 encrypted-metadata pastes. The real kind and all
    /// file/directory metadata live inside encrypted metadata.
    Bundle,
}

/// Password-wrapped content encryption key (envelope encryption).
/// `wrapped_key` is the 32-byte CEK + 16-byte Poly1305 tag, sealed
/// with a key derived from the paste password via Argon2id + HKDF.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct KeyEnvelope {
    pub wrap_nonce: [u8; 12],
    #[serde(with = "serde_bytes_48")]
    pub wrapped_key: [u8; 48],
}

/// A content key sealed to a recipient account's X25519 public key.
/// `ephemeral_pub` is the sender's one-shot X25519 public key;
/// `sealed_cek` is the 32-byte CEK + 16-byte Poly1305 tag sealed with
/// `HKDF-SHA256(ECDH(ephemeral_priv, recipient_pub), "mitsuzo-recipient-key")`.
/// By X25519 symmetry the same `sealed_cek` opens with the recipient's
/// account scalar (`ECDH(recipient_priv, ephemeral_pub)`), so both the
/// recipient and the sender (who retains `ephemeral_priv`) can decrypt.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct RecipientEnvelope {
    /// Full 32-byte SHA-256 of the recipient's public key.
    pub recipient_kid: [u8; 32],
    /// One-shot sender public key.
    pub ephemeral_pub: [u8; 32],
    /// ChaCha20-Poly1305 nonce used to seal the CEK.
    pub nonce: [u8; 12],
    #[serde(with = "serde_bytes_48")]
    pub sealed_cek: [u8; 48],
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct CreatePasteHeader {
    pub nonce: [u8; 12],
    pub salt: Option<[u8; 16]>,
    pub password_hash: Option<[u8; 32]>,
    pub key: Option<KeyEnvelope>,
    pub try_count: Option<u32>,
    pub ttl_seconds: Option<u32>,
    pub data_type: DataType,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub total_chunks: u32,
    pub allow_download: bool,
    pub burn_after_read: bool,
    pub burn_receipt_hash: [u8; 32],
    /// Recipient mode: set when the paste is encrypted to an account. When
    /// set, `salt`/`password_hash`/`key` must all be `None` (and vice versa).
    /// Carries the recipient's public key so the server can authenticate a
    /// futute `/data` fetch even if the account is later deleted.
    pub recipient: Option<RecipientEnvelope>,
    pub recipient_pub: Option<[u8; 32]>,
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct InitPasteResponse {
    pub id: String,
    /// Random per-paste secret proving the sender owns this paste. The server
    /// stores only `SHA-256(upload_token)` and requires the token in the
    /// `X-Upload-Token` header on chunk uploads and completion, so a third
    /// party who guesses the (enumerable) paste id cannot inject chunks.
    pub upload_token: [u8; 32],
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct ChunkInfoResponse {
    pub received: u32,
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct GetPasteHeader {
    pub id: String,
    pub nonce: [u8; 12],
    pub data_type: DataType,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub total_size: u64,
    pub total_chunks: u32,
    pub allow_download: bool,
    /// Password-wrapped content key, delivered only with the authenticated
    /// blob. `None` for legacy pastes created before envelope encryption.
    pub key: Option<KeyEnvelope>,
    /// Remaining tries after this successful decryption.
    pub try_count: u32,
    /// Seconds until the paste expires (0/MAX when it never expires).
    pub ttl: u64,
    pub burn_after_read: bool,
    /// Present for recipient-mode pastes: carries the envelope the client
    /// needs to open the CEK via ECDH after authenticating.
    pub recipient: Option<RecipientEnvelope>,
}

/// Canonical bytes committed by the BLAKE3 EOF record. Keep the field order stable.
#[allow(clippy::too_many_arguments)]
pub fn blake3_metadata_binding(
    id: &str,
    data_type: &DataType,
    filename: &Option<String>,
    content_type: &Option<String>,
    total_chunks: u32,
    total_size: u64,
    allow_download: bool,
    burn_after_read: bool,
) -> Vec<u8> {
    bitcode::encode(&(
        3u8,
        id.to_owned(),
        data_type.clone(),
        filename.clone(),
        content_type.clone(),
        total_chunks,
        total_size,
        allow_download,
        burn_after_read,
    ))
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct XWingPasteFrame {
    pub header: GetPasteHeader,
    pub xwing_ciphertext: Vec<u8>,
    pub xchacha_nonce: Option<[u8; 24]>,
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct Blake3PasteFrame {
    pub header: GetPasteHeader,
    pub xwing_ciphertext: Option<Vec<u8>>,
    pub xchacha_nonce: Option<[u8; 24]>,
}

impl GetPasteHeader {
    /// Serialize as a length-prefixed metadata frame: `[u32 LE len][bitcode]`.
    pub fn encode_frame(&self) -> Vec<u8> {
        let header_bytes = bitcode::encode(self);
        let mut out = Vec::with_capacity(4 + header_bytes.len());
        out.extend_from_slice(&(header_bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(&header_bytes);
        out
    }

    pub fn encode_xchacha_frame(&self, nonce: &[u8; 24]) -> Vec<u8> {
        let encoded = bitcode::encode(self);
        let mut out = Vec::with_capacity(36 + encoded.len());
        out.extend_from_slice(&((32 + encoded.len()) as u32).to_le_bytes());
        out.extend_from_slice(XCHACHA_FORMAT_MARKER);
        out.extend_from_slice(nonce);
        out.extend_from_slice(&encoded);
        out
    }

    pub fn encode_xwing_frame(
        &self,
        xwing_ciphertext: Vec<u8>,
        xchacha_nonce: Option<[u8; 24]>,
    ) -> Vec<u8> {
        let encoded = bitcode::encode(&XWingPasteFrame {
            header: self.clone(),
            xwing_ciphertext,
            xchacha_nonce,
        });
        let mut inner = Vec::with_capacity(8 + encoded.len());
        inner.extend_from_slice(XWING_FORMAT_MARKER);
        inner.extend_from_slice(&encoded);
        let mut out = Vec::with_capacity(4 + inner.len());
        out.extend_from_slice(&(inner.len() as u32).to_le_bytes());
        out.extend_from_slice(&inner);
        out
    }

    pub fn encode_blake3_frame(
        &self,
        xwing_ciphertext: Option<Vec<u8>>,
        xchacha_nonce: Option<[u8; 24]>,
    ) -> Vec<u8> {
        let encoded = bitcode::encode(&Blake3PasteFrame {
            header: self.clone(),
            xwing_ciphertext,
            xchacha_nonce,
        });
        let mut inner = Vec::with_capacity(8 + encoded.len());
        inner.extend_from_slice(BLAKE3_FORMAT_MARKER);
        inner.extend_from_slice(&encoded);
        let mut out = Vec::with_capacity(4 + inner.len());
        out.extend_from_slice(&(inner.len() as u32).to_le_bytes());
        out.extend_from_slice(&inner);
        out
    }
}

/// Decode either frame format, borrowing the ciphertext from the response.
pub type DecodedPasteFrame<'a> = (
    GetPasteHeader,
    Option<[u8; 24]>,
    Option<Vec<u8>>,
    &'a [u8],
    bool,
);

pub fn split_paste_frame_with_nonce(data: &[u8]) -> Result<DecodedPasteFrame<'_>, String> {
    if data.len() < 4 {
        return Err("truncated paste frame".to_string());
    }
    let len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let end = 4usize
        .checked_add(len)
        .ok_or("invalid paste frame length")?;
    if end > data.len() {
        return Err("truncated paste frame".to_string());
    }
    let header = &data[4..end];
    if header.starts_with(BLAKE3_FORMAT_MARKER) {
        let frame: Blake3PasteFrame = bitcode::decode(&header[8..]).map_err(|e| e.to_string())?;
        return Ok((
            frame.header,
            frame.xchacha_nonce,
            frame.xwing_ciphertext,
            &data[end..],
            true,
        ));
    }
    if header.starts_with(XWING_FORMAT_MARKER) {
        let frame: XWingPasteFrame = bitcode::decode(&header[8..]).map_err(|e| e.to_string())?;
        return Ok((
            frame.header,
            frame.xchacha_nonce,
            Some(frame.xwing_ciphertext),
            &data[end..],
            false,
        ));
    }
    let (encoded, nonce) = if header.starts_with(XCHACHA_FORMAT_MARKER) {
        if header.len() < 32 {
            return Err("truncated XChaCha frame".to_string());
        }
        let nonce: [u8; 24] = header[8..32]
            .try_into()
            .map_err(|_| "truncated XChaCha frame".to_string())?;
        (&header[32..], Some(nonce))
    } else {
        (header, None)
    };
    let parsed = bitcode::decode(encoded).map_err(|e| e.to_string())?;
    Ok((parsed, nonce, None, &data[end..], false))
}

/// Split a framed paste body into its metadata header and the trailing
/// ciphertext.
pub fn split_paste_frame(data: &[u8]) -> Result<(GetPasteHeader, &[u8]), String> {
    if data.len() < 4 {
        return Err("truncated paste frame".to_string());
    }
    let len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if 4 + len > data.len() {
        return Err("truncated paste frame".to_string());
    }
    let header: GetPasteHeader = bitcode::decode(&data[4..4 + len]).map_err(|e| e.to_string())?;
    Ok((header, &data[4 + len..]))
}

/// The recipient account a paste is encrypted to, served pre-auth so the
/// client can tell the user exactly which account must be unlocked.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct PasteRecipientInfo {
    /// Full 32-byte SHA-256 of the recipient's public key.
    pub kid: [u8; 32],
    /// 20-byte display prefix (`0x` + 40 hex in URLs).
    pub kid_prefix: [u8; 20],
    /// Registered display name, if the account still exists on the server.
    pub name: Option<String>,
}

/// How a paste authenticates. Served explicitly in the `/salt` probe so
/// clients never have to infer the mode from `salt: None` or a 404.
#[derive(
    Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, Copy, PartialEq,
)]
pub enum PasteAuthMode {
    /// Sealed to a password; authenticated with `X-Password-Hash`.
    Password,
    /// Sealed to a user account; authenticated with `X-Account-Proof` after
    /// solving the server challenge with the account's X25519 key.
    Recipient,
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct GetSaltResponse {
    /// Explicit auth mode. Unlike guessing from `salt: None` / a 404, this
    /// is unambiguous: `Password` always carries the Argon2id salt, and
    /// `Recipient` always carries a recipient.
    pub mode: PasteAuthMode,
    /// Argon2id salt for password-mode pastes. `None` for recipient mode.
    /// Served without authentication — the client needs it to derive the
    /// validation key before it can produce the password hash. All other
    /// metadata requires X-Password-Hash (or X-Account-Proof) and is
    /// delivered in the authenticated /data metadata frame.
    pub salt: Option<Vec<u8>>,
    /// Who can decrypt this paste. `Some` only for recipient-mode pastes.
    pub recipient: Option<PasteRecipientInfo>,
}

/// Body of an unauthenticated (401) attempt against a content or password
/// endpoint. Carries the remaining try count and TTL so the UI can stay in
/// sync with the server's enforcement.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct FailedAttempt {
    pub try_count: u32,
    pub ttl: u64,
}

/// Body of `POST /paste/{id}/password`. New credentials only — the old
/// password hash travels in the `X-Password-Hash` header for authentication.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct ChangePasswordRequest {
    pub salt: [u8; 16],
    pub password_hash: [u8; 32],
    pub key: KeyEnvelope,
}

#[derive(bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct PasteMeta {
    pub blake3_integrity: bool,
    pub try_count: u32,
    pub expiration_timestamp: u64,
    pub data_type: DataType,
    pub filename: Option<String>,
    pub content_type: Option<String>,
    pub total_chunks: u32,
    pub allow_download: bool,
    pub burn_after_read: bool,
    /// Recipient account public key for recipient-mode pastes. Lets the
    /// server seal a `/data` challenge even if the account is later removed.
    pub recipient_pub: Option<[u8; 32]>,
    /// Full 32-byte SHA-256 of the recipient's public key.
    pub recipient_kid: Option<[u8; 32]>,
    /// Opaque authenticated metadata for protocol v2. The server never parses
    /// file names, paths, MIME types, or bundle manifests from it.
    pub encrypted_metadata: Option<Vec<u8>>,
    /// Exact encrypted payload size for v2 pastes.
    pub ciphertext_size: Option<u64>,
}

pub struct PasteListing {
    pub id: String,
    pub size: u64,
    pub data_type: DataType,
    pub filename: Option<String>,
}

/// Password-encrypted portable account key blob. The X25519 scalar is
/// ChaCha20-Poly1305-wrapped with the key-encryption key derived from the
/// account password via Argon2id (`mitsuzo_core::derive_keys`). Identical
/// format in the browser (`localStorage`) and the CLI
/// (`~/.config/mitsuzo/account.enc`) so one account works in both clients.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct AccountKeyBlob {
    pub salt: [u8; 16],
    pub wrap_nonce: [u8; 12],
    #[serde(with = "serde_bytes_48")]
    pub wrapped: [u8; 48],
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct RegisterAccountRequest {
    /// Full 32-byte SHA-256 of `xwing_pubkey`. The server recomputes and checks it.
    pub kid: [u8; 32],
    /// X25519 key used to authenticate account access.
    pub pubkey: [u8; 32],
    /// Required X-Wing public key. New accounts must be ready for hybrid
    /// post-quantum recipient pastes at creation time.
    pub xwing_pubkey: Vec<u8>,
    pub name: String,
}

/// Persisted account record (sled `acct:` namespace).
#[derive(bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct AccountRecord {
    pub kid: [u8; 32],
    pub pubkey: [u8; 32],
    pub name: String,
    pub created_at: u64,
    pub xwing_pubkey: Option<Vec<u8>>,
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct AccountProfileResponse {
    /// Full 32-byte SHA-256 of the account identity public key.
    pub kid: [u8; 32],
    /// 20-byte display prefix (`0x` + 40 hex chars in URLs).
    pub kid_prefix: [u8; 20],
    /// X25519 public key still used for account challenge authentication.
    pub pubkey: [u8; 32],
    pub name: String,
}

/// X-Wing public encapsulation key published for recipient paste encryption.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct AccountXWingKeyResponse {
    pub public_key: Vec<u8>,
}

/// Authenticated publication of an account's X-Wing key. Changing the key
/// changes the account id, so key rotation creates a separate account.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct AccountXWingKeyRequest {
    pub public_key: Vec<u8>,
    pub challenge_response: [u8; 32],
}

/// Server-issued login challenge. `ephemeral_pub` is the server's one-shot
/// X25519 public key; `sealed` holds a random 32-byte response nonce sealed
/// with `HKDF-SHA256(ECDH(server_ephemeral_priv, account_pubkey), "mitsuzo-challenge-key")`.
/// The client recovers the nonce via `ECDH(account_scalar, ephemeral_pub)`
/// and returns it in an `X-Account-Proof` header or a `ChangeNameRequest`.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct ChallengeResponse {
    pub ephemeral_pub: [u8; 32],
    /// ChaCha20-Poly1305 nonce used to seal `sealed`.
    pub nonce: [u8; 12],
    #[serde(with = "serde_bytes_48")]
    pub sealed: [u8; 48],
}

/// Challenge for registration with proof of both account keys.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct AccountRegistrationChallenge {
    pub challenge: ChallengeResponse,
    pub xwing_ciphertext: Vec<u8>,
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct AccountRegistrationProof {
    pub public_key: Vec<u8>,
    pub challenge_response: [u8; 32],
    pub xwing_response: [u8; 32],
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct ChangeNameRequest {
    pub name: String,
    /// The 32-byte response nonce recovered by solving the challenge.
    pub challenge_response: [u8; 32],
}

/// Body of the 401 issued by the recipient branch of `/api/paste/{id}/data`.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct RecipientAuthChallenge {
    pub challenge: ChallengeResponse,
}

/// A paste addressed to a user account, listed in that account's inbox.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct PasteInboxListing {
    pub id: String,
    pub data_type: DataType,
    pub filename: Option<String>,
    pub created_at: u64,
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct InboxResponse {
    pub pastes: Vec<PasteInboxListing>,
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct GetStatsResponse {
    pub pastes_all_time: u64,
    pub pastes_daily: u64,
    pub requests_success_all_time: u64,
    pub requests_success_daily: u64,
    pub requests_fail_all_time: u64,
    pub requests_fail_daily: u64,
    pub demo_mode: bool,
    pub max_ttl_seconds: u32,
    pub max_file_size: u64,
}

/// Explicit protocol version markers. Legacy frames have no version prefix
/// and remain readable through `split_versioned_paste_frame`.
pub const PROTOCOL_VERSION_LEGACY: u16 = 1;
pub const PROTOCOL_VERSION_ENCRYPTED_BUNDLE: u16 = 2;
/// Protocol version for capsule-backed online pastes. The payload is a
/// capsule encrypted payload (content chunks followed by a capsule final
/// commitment) and preserves the capsule format commitments.
pub const PROTOCOL_VERSION_CAPSULE: u16 = 3;

/// Prefix for the v2 create request carrying encrypted metadata.
pub const ENCRYPTED_CREATE_FORMAT_MARKER: &[u8; 8] = b"MITSUE2C";
/// Prefix for the v2 authenticated download frame.
pub const ENCRYPTED_FRAME_FORMAT_MARKER: &[u8; 8] = b"MITSUE2R";
/// Magic prefix for encrypted metadata produced by `mitsuzo-core`.
pub const ENCRYPTED_METADATA_MAGIC: &[u8; 8] = b"MITSUM2\0";
pub const ENCRYPTED_METADATA_VERSION: u16 = 2;
/// Magic prefix for the v2 end-of-stream commitment record.
pub const V2_COMMITMENT_MAGIC: &[u8; 8] = b"MITSUC2\0";
/// Prefix for capsule-backed v3 create requests.
pub const CAPSULE_CREATE_FORMAT_MARKER: &[u8; 8] = b"MITSUE3C";
/// Prefix for capsule-backed v3 download frames.
pub const CAPSULE_FRAME_FORMAT_MARKER: &[u8; 8] = b"MITSUE3R";
/// Fixed capsule final commitment record length: magic(8) + version(2) +
/// nonce(24) + encrypted fixed body(156) + AEAD tag(16).
pub const CAPSULE_COMMITMENT_RECORD_LEN: usize = 206;

#[derive(
    Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, Copy, PartialEq, Eq,
)]
pub enum CipherSuite {
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl CipherSuite {
    pub fn nonce_len(self) -> usize {
        match self {
            Self::ChaCha20Poly1305 => 12,
            Self::XChaCha20Poly1305 => 24,
        }
    }
}

/// Prefix for multi-recipient encrypted-bundle create requests.
pub const MULTI_RECIPIENT_CREATE_FORMAT_MARKER: &[u8; 8] = b"MITSUMR1";

/// One recipient envelope for a multi-recipient paste.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct MultiRecipientEnvelope {
    pub recipient: RecipientEnvelope,
    /// Recipient X25519 public key used for challenge authentication.
    pub recipient_pub: [u8; 32],
    /// X-Wing KEM ciphertext used to recover the recipient's shared secret.
    pub xwing_ciphertext: Vec<u8>,
}

/// Protocol v2 create request encrypted to multiple recipient accounts. Each
/// recipient receives an independent X-Wing encapsulation of the same CEK;
/// the encrypted payload and metadata are shared.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct CreatePasteMultiRequest {
    pub protocol_version: u16,
    pub cipher: CipherSuite,
    pub nonce: Vec<u8>,
    pub ttl_seconds: Option<u32>,
    pub allow_download: bool,
    pub burn_after_read: bool,
    pub burn_receipt_hash: [u8; 32],
    pub total_chunks: u32,
    pub ciphertext_size: u64,
    pub encrypted_metadata: Vec<u8>,
    pub recipients: Vec<MultiRecipientEnvelope>,
}

pub fn encode_multi_recipient_create(request: &CreatePasteMultiRequest) -> Vec<u8> {
    let encoded = bitcode::encode(request);
    let mut result = Vec::with_capacity(8 + encoded.len());
    result.extend_from_slice(MULTI_RECIPIENT_CREATE_FORMAT_MARKER);
    result.extend_from_slice(&encoded);
    result
}

/// Version 2 paste creation request. All user-visible file and bundle metadata
/// travels in `encrypted_metadata`; the server only receives delivery and
/// authorization state.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct CreatePasteV2Request {
    pub protocol_version: u16,
    pub cipher: CipherSuite,
    pub nonce: Vec<u8>,
    pub salt: Option<[u8; 16]>,
    pub password_hash: Option<[u8; 32]>,
    pub key: Option<KeyEnvelope>,
    pub try_count: Option<u32>,
    pub ttl_seconds: Option<u32>,
    pub allow_download: bool,
    pub burn_after_read: bool,
    pub burn_receipt_hash: [u8; 32],
    pub recipient: Option<RecipientEnvelope>,
    pub recipient_pub: Option<[u8; 32]>,
    pub xwing_ciphertext: Option<Vec<u8>>,
    /// Number of transport-independent content ciphertext chunks (excluding
    /// the final v2 commitment chunk).
    pub total_chunks: u32,
    /// Exact ciphertext payload size including the v2 commitment chunk.
    pub ciphertext_size: u64,
    pub encrypted_metadata: Vec<u8>,
}

pub fn encode_v2_create(request: &CreatePasteV2Request) -> Vec<u8> {
    let encoded = bitcode::encode(request);
    let mut result = Vec::with_capacity(8 + encoded.len());
    result.extend_from_slice(ENCRYPTED_CREATE_FORMAT_MARKER);
    result.extend_from_slice(&encoded);
    result
}

/// Encode a capsule-backed v3 create request. The request carries delivery
/// policy and authentication fields; the encrypted payload/commitment remain
/// the unchanged capsule payload.
pub fn encode_capsule_create(request: &CreatePasteV2Request) -> Vec<u8> {
    let encoded = bitcode::encode(request);
    let mut result = Vec::with_capacity(8 + encoded.len());
    result.extend_from_slice(CAPSULE_CREATE_FORMAT_MARKER);
    result.extend_from_slice(&encoded);
    result
}

/// Version 2 download metadata header. File names, MIME types, manifests, and
/// paths are only present inside `encrypted_metadata`.
#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct GetPasteV2Header {
    pub protocol_version: u16,
    pub id: String,
    pub cipher: CipherSuite,
    pub nonce: Vec<u8>,
    pub total_chunks: u32,
    pub ciphertext_size: u64,
    pub allow_download: bool,
    pub key: Option<KeyEnvelope>,
    pub try_count: u32,
    pub ttl: u64,
    pub burn_after_read: bool,
    pub recipient: Option<RecipientEnvelope>,
    pub xwing_ciphertext: Option<Vec<u8>>,
    pub encrypted_metadata: Vec<u8>,
}

#[derive(Serialize, Deserialize, bitcode::Encode, bitcode::Decode, Debug, Clone, PartialEq)]
pub struct V2PasteFrame {
    pub header: GetPasteV2Header,
}

impl GetPasteV2Header {
    /// `[u32 LE inner_len][marker][bitcode(V2PasteFrame)]`, matching the
    /// legacy length-prefixed frame envelope so streaming parsers stay simple.
    pub fn encode_v2_frame(&self) -> Vec<u8> {
        self.encode_frame_with_marker(ENCRYPTED_FRAME_FORMAT_MARKER)
    }

    /// Encode a capsule-backed v3 download metadata frame.
    pub fn encode_capsule_frame(&self) -> Vec<u8> {
        self.encode_frame_with_marker(CAPSULE_FRAME_FORMAT_MARKER)
    }

    fn encode_frame_with_marker(&self, marker: &[u8; 8]) -> Vec<u8> {
        let encoded = bitcode::encode(&V2PasteFrame {
            header: self.clone(),
        });
        let inner_len = 8 + encoded.len();
        let mut out = Vec::with_capacity(4 + inner_len);
        out.extend_from_slice(&(inner_len as u32).to_le_bytes());
        out.extend_from_slice(marker);
        out.extend_from_slice(&encoded);
        out
    }
}

/// Parse a v2 metadata frame, returning the header and trailing ciphertext.
pub fn split_v2_paste_frame(data: &[u8]) -> Result<(GetPasteV2Header, &[u8]), String> {
    split_framed_v2_header(
        data,
        ENCRYPTED_FRAME_FORMAT_MARKER,
        PROTOCOL_VERSION_ENCRYPTED_BUNDLE,
    )
}

/// Parse a capsule-backed v3 metadata frame.
pub fn split_capsule_paste_frame(data: &[u8]) -> Result<(GetPasteV2Header, &[u8]), String> {
    split_framed_v2_header(data, CAPSULE_FRAME_FORMAT_MARKER, PROTOCOL_VERSION_CAPSULE)
}

fn split_framed_v2_header<'a>(
    data: &'a [u8],
    marker: &[u8; 8],
    expected_version: u16,
) -> Result<(GetPasteV2Header, &'a [u8]), String> {
    if data.len() < 4 {
        return Err("truncated paste frame".to_string());
    }
    let len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let end = 4usize
        .checked_add(len)
        .ok_or("invalid paste frame length")?;
    if end > data.len() || len < 8 {
        return Err("truncated paste frame".to_string());
    }
    let header = &data[4..end];
    if !header.starts_with(marker) {
        return Err("unexpected paste frame format".to_string());
    }
    let frame: V2PasteFrame = bitcode::decode(&header[8..]).map_err(|error| error.to_string())?;
    if frame.header.protocol_version != expected_version {
        return Err("unsupported paste protocol version".to_string());
    }
    Ok((frame.header, &data[end..]))
}

/// Explicitly versioned frame parser used by new clients.
pub enum VersionedPasteFrame<'a> {
    Legacy {
        header: GetPasteHeader,
        xchacha_nonce: Option<[u8; 24]>,
        xwing_ciphertext: Option<Vec<u8>>,
        ciphertext: &'a [u8],
        blake3_integrity: bool,
    },
    V2 {
        header: GetPasteV2Header,
        ciphertext: &'a [u8],
    },
    Capsule {
        header: GetPasteV2Header,
        ciphertext: &'a [u8],
    },
}

pub fn split_versioned_paste_frame(data: &[u8]) -> Result<VersionedPasteFrame<'_>, String> {
    if data.len() < 4 {
        return Err("truncated paste frame".to_string());
    }
    let len = u32::from_le_bytes([data[0], data[1], data[2], data[3]]) as usize;
    let inner_start = 4usize.checked_add(0).ok_or("invalid paste frame length")?;
    let inner_end = inner_start
        .checked_add(len)
        .ok_or("invalid paste frame length")?;
    if inner_end > data.len() {
        return Err("truncated paste frame".to_string());
    }
    if data[inner_start..inner_end].starts_with(ENCRYPTED_FRAME_FORMAT_MARKER) {
        let (header, ciphertext) = split_v2_paste_frame(data)?;
        return Ok(VersionedPasteFrame::V2 { header, ciphertext });
    }
    if data[inner_start..inner_end].starts_with(CAPSULE_FRAME_FORMAT_MARKER) {
        let (header, ciphertext) = split_capsule_paste_frame(data)?;
        return Ok(VersionedPasteFrame::Capsule { header, ciphertext });
    }
    let (header, xchacha_nonce, xwing_ciphertext, ciphertext, blake3_integrity) =
        split_paste_frame_with_nonce(data)?;
    Ok(VersionedPasteFrame::Legacy {
        header,
        xchacha_nonce,
        xwing_ciphertext,
        ciphertext,
        blake3_integrity,
    })
}

/// Ciphertext length of the fixed v2 commitment record for a paste ID.
pub fn v2_commitment_ciphertext_len(paste_id_len: usize) -> usize {
    // magic(8) + version(2) + id_len(2) + id + total_chunks(4) + archive_len(8)
    // + manifest_hash(32) + archive_hash(32) + AEAD tag(16)
    104usize.saturating_add(paste_id_len)
}

#[cfg(test)]
mod frame_tests {
    use super::*;

    #[test]
    fn extended_frames_are_distinct_and_legacy_frames_still_decode() {
        let header = GetPasteHeader {
            id: "123456".into(),
            nonce: [1; 12],
            data_type: DataType::Text,
            filename: None,
            content_type: None,
            total_size: 5,
            total_chunks: 1,
            allow_download: true,
            key: None,
            try_count: 5,
            ttl: 60,
            burn_after_read: false,
            recipient: None,
        };
        let mut legacy = header.encode_frame();
        legacy.extend_from_slice(b"body");
        let (parsed, nonce, kem, body, integrity) = split_paste_frame_with_nonce(&legacy).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(nonce, None);
        assert_eq!(kem, None);
        assert!(!integrity);
        assert_eq!(body, b"body");
        assert_eq!(split_paste_frame(&legacy).unwrap().0, header);
        let mut extended = header.encode_xchacha_frame(&[9; 24]);
        extended.extend_from_slice(b"body");
        let (parsed, nonce, kem, body, integrity) =
            split_paste_frame_with_nonce(&extended).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(nonce, Some([9; 24]));
        assert_eq!(kem, None);
        assert!(!integrity);
        assert_eq!(body, b"body");
        assert!(split_paste_frame(&extended).is_err());
        assert!(split_paste_frame_with_nonce(&extended[..20]).is_err());
        let mut integrity_frame = header.encode_blake3_frame(None, Some([7; 24]));
        integrity_frame.extend_from_slice(b"body");
        let (parsed, nonce, kem, body, integrity) =
            split_paste_frame_with_nonce(&integrity_frame).unwrap();
        assert_eq!(parsed, header);
        assert_eq!(nonce, Some([7; 24]));
        assert_eq!(kem, None);
        assert_eq!(body, b"body");
        assert!(integrity);
    }

    #[test]
    fn v2_frames_are_versioned_and_parser_keeps_legacy_support() {
        let legacy = GetPasteHeader {
            id: "123456".into(),
            nonce: [1; 12],
            data_type: DataType::Text,
            filename: None,
            content_type: None,
            total_size: 5,
            total_chunks: 1,
            allow_download: true,
            key: None,
            try_count: 5,
            ttl: 60,
            burn_after_read: false,
            recipient: None,
        };
        let mut legacy_frame = legacy.encode_frame();
        legacy_frame.extend_from_slice(b"legacy-body");
        match split_versioned_paste_frame(&legacy_frame).unwrap() {
            VersionedPasteFrame::Legacy {
                header, ciphertext, ..
            } => {
                assert_eq!(header, legacy);
                assert_eq!(ciphertext, b"legacy-body");
            }
            VersionedPasteFrame::V2 { .. } | VersionedPasteFrame::Capsule { .. } => {
                panic!("expected legacy frame")
            }
        }

        let header = GetPasteV2Header {
            protocol_version: PROTOCOL_VERSION_ENCRYPTED_BUNDLE,
            id: "654321".into(),
            cipher: CipherSuite::XChaCha20Poly1305,
            nonce: vec![9; 24],
            total_chunks: 3,
            ciphertext_size: 1234,
            allow_download: true,
            key: None,
            try_count: 4,
            ttl: 120,
            burn_after_read: true,
            recipient: None,
            xwing_ciphertext: None,
            encrypted_metadata: vec![7; 64],
        };
        let mut frame = header.encode_v2_frame();
        frame.extend_from_slice(b"v2-body");
        match split_versioned_paste_frame(&frame).unwrap() {
            VersionedPasteFrame::V2 {
                header: parsed,
                ciphertext,
            } => {
                assert_eq!(parsed, header);
                assert_eq!(ciphertext, b"v2-body");
            }
            VersionedPasteFrame::Legacy { .. } | VersionedPasteFrame::Capsule { .. } => {
                panic!("expected v2 frame")
            }
        }
        assert!(split_v2_paste_frame(&legacy_frame).is_err());
        assert_eq!(v2_commitment_ciphertext_len(6), 110);

        let capsule_header = GetPasteV2Header {
            protocol_version: PROTOCOL_VERSION_CAPSULE,
            id: "111222".into(),
            cipher: CipherSuite::XChaCha20Poly1305,
            nonce: vec![4; 24],
            total_chunks: 2,
            ciphertext_size: 4321,
            allow_download: true,
            key: None,
            try_count: 2,
            ttl: 60,
            burn_after_read: false,
            recipient: None,
            xwing_ciphertext: None,
            encrypted_metadata: vec![8; 48],
        };
        let mut capsule_frame = capsule_header.encode_capsule_frame();
        capsule_frame.extend_from_slice(b"capsule-body");
        match split_versioned_paste_frame(&capsule_frame).unwrap() {
            VersionedPasteFrame::Capsule {
                header: parsed,
                ciphertext,
            } => {
                assert_eq!(parsed, capsule_header);
                assert_eq!(ciphertext, b"capsule-body");
            }
            _ => panic!("expected capsule frame"),
        }
        assert!(split_v2_paste_frame(&capsule_frame).is_err());
        assert!(split_capsule_paste_frame(&frame).is_err());
    }
}
