use crate::AppState;
use crate::client::ClientIp;
use axum::{
    body::{Body, Bytes},
    extract::{Path, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose};
use bitcode::{decode, encode};
use futures::stream::{self, StreamExt};
use mitsuzo_core::{
    KeyEncapsulation, MAX_ENCRYPTED_METADATA_LEN, XWING_PUBLIC_KEY_SIZE, XWingKeyEncapsulation,
    generate_x25519_keypair, get_plaintext_size, kid_from_xwing_pubkey, seal_challenge,
    sha256_digest,
};
use mitsuzo_types::{
    AccountProfileResponse, AccountRecord, AccountRegistrationChallenge, AccountRegistrationProof,
    AccountXWingKeyRequest, AccountXWingKeyResponse, CAPSULE_COMMITMENT_RECORD_LEN,
    CAPSULE_CREATE_FORMAT_MARKER, CHUNK_SIZE, ChallengeResponse, ChangeNameRequest,
    ChangePasswordRequest, ChunkInfoResponse, CreatePasteHeader, CreatePasteMultiRequest,
    CreatePasteV2Request, ENCRYPTED_CREATE_FORMAT_MARKER, ENCRYPTED_METADATA_MAGIC, FailedAttempt,
    GetPasteHeader, GetPasteV2Header, GetSaltResponse, GetStatsResponse, InboxResponse,
    InitPasteResponse, MULTI_RECIPIENT_CREATE_FORMAT_MARKER, PROTOCOL_VERSION_CAPSULE,
    PROTOCOL_VERSION_ENCRYPTED_BUNDLE, PasteAuthMode, PasteRecipientInfo, RecipientAuthChallenge,
    RecipientEnvelope, RegisterAccountRequest, UPLOAD_CHUNK_SIZE, v2_commitment_ciphertext_len,
};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Component, Path as FsPath};
use std::sync::{Mutex, OnceLock};
use tokio::io::AsyncReadExt;
use tracing::info;

/// A static file plus its precomputed strong ETag.
struct StaticAsset {
    content: Bytes,
    etag: String,
}

#[cfg(feature = "embedded-frontend")]
static EMBEDDED_FRONTEND: include_dir::Dir<'_> = include_dir::include_dir!(
    "$CARGO_MANIFEST_DIR/../../target/dx/mitsuzo-frontend/release/web/public"
);

fn static_cache() -> &'static Mutex<HashMap<String, StaticAsset>> {
    static CACHE: OnceLock<Mutex<HashMap<String, StaticAsset>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn etag(content: &[u8]) -> String {
    let digest = sha256_digest(content);
    format!(
        "\"{}\"",
        digest
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect::<String>()
    )
}

fn safe_static_path(name: &str) -> bool {
    !name.is_empty()
        && !name.contains('\\')
        && FsPath::new(name)
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

/// Prefer files beside the executable for custom deployments, then serve the
/// compile-time embedded frontend when the binary was built with that feature.
fn read_static(name: &str) -> Result<Bytes, StatusCode> {
    if !safe_static_path(name) {
        return Err(StatusCode::NOT_FOUND);
    }

    if let Some(public_dir) = std::env::current_exe()
        .ok()
        .and_then(|executable| executable.parent().map(|path| path.join("public")))
        .and_then(|path| fs::canonicalize(path).ok())
        && let Ok(path) = fs::canonicalize(public_dir.join(name))
        && path.starts_with(&public_dir)
        && path.is_file()
    {
        return fs::read(path)
            .map(Bytes::from)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[cfg(feature = "embedded-frontend")]
    if let Some(file) = EMBEDDED_FRONTEND.get_file(name) {
        return Ok(Bytes::from_static(file.contents()));
    }

    Err(StatusCode::NOT_FOUND)
}

/// Load a static file and its ETag once per process.
fn load_static(name: &str) -> Result<StaticAsset, StatusCode> {
    if let Some(asset) = static_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .get(name)
    {
        return Ok(StaticAsset {
            content: asset.content.clone(),
            etag: asset.etag.clone(),
        });
    }

    let content = read_static(name)?;
    let asset = StaticAsset {
        etag: etag(&content),
        content,
    };
    static_cache()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            name.to_string(),
            StaticAsset {
                content: asset.content.clone(),
                etag: asset.etag.clone(),
            },
        );
    Ok(asset)
}

fn static_response(
    headers: &HeaderMap,
    asset: &StaticAsset,
    content_type: &str,
    cache_control: &str,
) -> Response {
    let etag_value =
        HeaderValue::from_str(&asset.etag).unwrap_or_else(|_| HeaderValue::from_static("\"\""));
    if headers.get(header::IF_NONE_MATCH).map(|v| v.as_bytes()) == Some(asset.etag.as_bytes()) {
        return Response::builder()
            .status(StatusCode::NOT_MODIFIED)
            .header(header::ETAG, etag_value)
            .header(header::CACHE_CONTROL, cache_control)
            .body(Body::empty())
            .expect("empty body");
    }
    Response::builder()
        .header(header::CONTENT_TYPE, content_type)
        .header(header::ETAG, etag_value)
        .header(header::CACHE_CONTROL, cache_control)
        .body(Body::from(asset.content.clone()))
        .expect("valid response")
}

pub async fn serve_index(headers: HeaderMap) -> Result<Response, StatusCode> {
    let asset = load_static("index.html").map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(static_response(&headers, &asset, "text/html", "no-cache"))
}

pub async fn fallback_to_index(headers: HeaderMap) -> Result<Response, StatusCode> {
    serve_index(headers).await
}

pub async fn serve_asset(
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let name = format!("assets/{name}");
    let asset = load_static(&name)?;
    let content_type = mime_guess::from_path(&name)
        .first_or_octet_stream()
        .to_string();
    Ok(static_response(
        &headers,
        &asset,
        &content_type,
        "public, max-age=31536000, immutable",
    ))
}

const DEFAULT_ROBOTS_TXT: &str = "User-agent: *\nDisallow: /api\nDisallow: /paste\nDisallow: /p\n";

pub async fn service_worker(headers: HeaderMap) -> Result<Response, StatusCode> {
    let asset = load_static("sw.js")?;
    Ok(static_response(
        &headers,
        &asset,
        "application/javascript; charset=utf-8",
        "no-cache",
    ))
}

pub async fn web_manifest(headers: HeaderMap) -> Result<Response, StatusCode> {
    let asset = load_static("manifest.webmanifest")?;
    Ok(static_response(
        &headers,
        &asset,
        "application/manifest+json; charset=utf-8",
        "no-cache",
    ))
}

pub async fn serve_icon(
    Path(name): Path<String>,
    headers: HeaderMap,
) -> Result<Response, StatusCode> {
    let name = format!("icons/{name}");
    let asset = load_static(&name)?;
    let content_type = mime_guess::from_path(&name)
        .first_or_octet_stream()
        .to_string();
    Ok(static_response(
        &headers,
        &asset,
        &content_type,
        "public, max-age=604800",
    ))
}

pub async fn robots_txt(headers: HeaderMap) -> Result<Response, StatusCode> {
    match load_static("robots.txt") {
        Ok(asset) => Ok(static_response(
            &headers,
            &asset,
            "text/plain",
            "public, max-age=3600",
        )),
        Err(_) => {
            let content = Bytes::from_static(DEFAULT_ROBOTS_TXT.as_bytes());
            let asset = StaticAsset {
                etag: etag(&content),
                content,
            };
            Ok(static_response(
                &headers,
                &asset,
                "text/plain",
                "public, max-age=3600",
            ))
        }
    }
}

pub async fn install_script(headers: HeaderMap) -> Result<Response, StatusCode> {
    let asset = load_static("install.sh")?;
    Ok(static_response(
        &headers,
        &asset,
        "text/plain; charset=utf-8",
        "public, max-age=3600",
    ))
}

fn validate_id(id: &str) -> Result<(), StatusCode> {
    (!id.is_empty() && id.chars().all(|c| c.is_ascii_digit()))
        .then_some(())
        .ok_or(StatusCode::NOT_FOUND)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut result: u8 = 0;
    for (x, y) in a.iter().zip(b.iter()) {
        result |= x ^ y;
    }
    result == 0
}

fn sha256(data: &[u8]) -> [u8; 32] {
    sha256_digest(data)
}

fn decoded_password_header(headers: &HeaderMap) -> Option<[u8; 32]> {
    let provided = headers
        .get("X-Password-Hash")
        .and_then(|value| value.to_str().ok())?;
    let decoded = general_purpose::STANDARD.decode(provided).ok()?;
    decoded.try_into().ok()
}

/// Authenticate an in-progress upload using the per-paste token issued by
/// `POST /paste`, verified in constant time against the stored hash.
async fn verify_upload_token(
    paste: &crate::entities::paste::Model,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    let Some(stored) = paste.upload_token_hash.as_ref() else {
        // Legacy paste with no token on record.
        return Err(StatusCode::FORBIDDEN);
    };
    let Some(provided) = headers
        .get("X-Upload-Token")
        .and_then(|value| value.to_str().ok())
    else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let token = general_purpose::STANDARD
        .decode(provided)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if constant_time_eq(&sha256(&token), stored) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

fn remaining_from_model(model: &crate::entities::paste::Model) -> (u32, u64) {
    let now = epoch_secs();
    let ttl = if model.expiration_timestamp > 0 && model.expiration_timestamp as u64 > now {
        model.expiration_timestamp as u64 - now
    } else {
        0
    };
    (std::cmp::max(model.try_count, 0) as u32, ttl)
}

fn max_cipher_len_for_paste(model: &crate::entities::paste::Model) -> Option<u64> {
    let meta = crate::db::meta_from_model(model)?;
    if model.version.is_encrypted_bundle() {
        return meta.ciphertext_size;
    }
    let chunks = u64::from(meta.total_chunks);
    let commitment = if meta.blake3_integrity {
        mitsuzo_types::BLAKE3_COMMITMENT_CIPHERTEXT_LEN as u64
    } else {
        0
    };
    Some(
        chunks
            .saturating_mul(CHUNK_SIZE as u64 + 16)
            .saturating_add(commitment),
    )
}

#[derive(Debug)]
pub(crate) enum ApiError {
    Status(StatusCode),
    Unauthorized { try_count: u32, ttl: u64 },
}

impl From<StatusCode> for ApiError {
    fn from(status: StatusCode) -> Self {
        ApiError::Status(status)
    }
}

impl From<crate::db::OpenContentError> for ApiError {
    fn from(error: crate::db::OpenContentError) -> Self {
        match error {
            crate::db::OpenContentError::NotFound => StatusCode::NOT_FOUND,
            crate::db::OpenContentError::Unauthorized => StatusCode::UNAUTHORIZED,
            crate::db::OpenContentError::Storage => StatusCode::INTERNAL_SERVER_ERROR,
        }
        .into()
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        match self {
            ApiError::Status(status) => status.into_response(),
            ApiError::Unauthorized { try_count, ttl } => (
                StatusCode::UNAUTHORIZED,
                Bytes::from(encode(&FailedAttempt { try_count, ttl })),
            )
                .into_response(),
        }
    }
}

/// Verify the password while reserving the guess budget for failed checks.
async fn authenticate_password(
    state: &AppState,
    paste: &crate::entities::paste::Model,
    headers: &HeaderMap,
    client_ip: &str,
) -> Result<[u8; 32], ApiError> {
    let provided = decoded_password_header(headers);
    match state
        .db
        .verify_password_attempt(&paste.uid, provided.as_ref(), &state.limiter, client_ip)
        .await
    {
        Ok(crate::db::PasswordCheck::Matched) => {
            Ok(provided.ok_or(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?)
        }
        Ok(crate::db::PasswordCheck::Wrong { remaining, ttl }) => {
            state.db.increment_fail().await;
            Err(ApiError::Unauthorized {
                try_count: remaining,
                ttl,
            })
        }
        Ok(crate::db::PasswordCheck::Missing { remaining, ttl }) => Err(ApiError::Unauthorized {
            try_count: remaining,
            ttl,
        }),
        Ok(crate::db::PasswordCheck::NotFound) => Err(ApiError::Status(StatusCode::NOT_FOUND)),
        Ok(crate::db::PasswordCheck::RateLimited) => {
            Err(ApiError::Status(StatusCode::TOO_MANY_REQUESTS))
        }
        Err(_) => Err(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR)),
    }
}

pub async fn init_paste(
    State(state): State<AppState>,
    client_ip: ClientIp,
    body: Bytes,
) -> Result<Vec<u8>, StatusCode> {
    let ip = client_ip.0;
    if !state.limiter.check(&format!("init:{}", ip), 10, 60).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }

    if body.starts_with(MULTI_RECIPIENT_CREATE_FORMAT_MARKER) {
        return init_paste_multi(&state, &body).await;
    }
    if body.starts_with(CAPSULE_CREATE_FORMAT_MARKER) {
        return init_encrypted_paste(&state, &body, true).await;
    }
    if body.starts_with(ENCRYPTED_CREATE_FORMAT_MARKER) {
        return init_encrypted_paste(&state, &body, false).await;
    }

    let (mut header, xchacha_nonce, xwing_ciphertext, blake3_integrity) = if body
        .starts_with(mitsuzo_types::BLAKE3_FORMAT_MARKER)
    {
        let request: mitsuzo_types::Blake3CreatePasteRequest =
            decode(&body[8..]).map_err(|_| StatusCode::BAD_REQUEST)?;
        (
            request.header,
            request.xchacha_nonce,
            request.xwing_ciphertext,
            true,
        )
    } else if body.starts_with(mitsuzo_types::XWING_FORMAT_MARKER) {
        let request: mitsuzo_types::XWingCreatePasteRequest =
            decode(&body[8..]).map_err(|_| StatusCode::BAD_REQUEST)?;
        (
            request.header,
            request.xchacha_nonce,
            Some(request.xwing_ciphertext),
            false,
        )
    } else if body.starts_with(mitsuzo_types::XCHACHA_FORMAT_MARKER) {
        if body.len() < 32 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let header: CreatePasteHeader = decode(&body[32..]).map_err(|_| StatusCode::BAD_REQUEST)?;
        (
            header,
            Some(
                body[8..32]
                    .try_into()
                    .map_err(|_| StatusCode::BAD_REQUEST)?,
            ),
            None,
            false,
        )
    } else {
        (
            decode(&body).map_err(|_| StatusCode::BAD_REQUEST)?,
            None,
            None,
            false,
        )
    };

    if header.total_chunks == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }

    let recipient_mode = header.recipient.is_some();
    let password_mode = match (&header.salt, &header.password_hash, &header.key) {
        (Some(_), Some(_), Some(_)) => true,
        (None, None, None) => false,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    if recipient_mode == password_mode {
        return Err(StatusCode::BAD_REQUEST);
    }
    if recipient_mode {
        let Some(recipient_pub) = header.recipient_pub else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let Some(recipient) = &header.recipient else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if let Some(ciphertext) = xwing_ciphertext.as_ref() {
            if ciphertext.len() != mitsuzo_core::XWING_CIPHERTEXT_SIZE {
                return Err(StatusCode::BAD_REQUEST);
            }
            let account = state
                .db
                .get_account_by_kid(&recipient.recipient_kid)
                .await
                .ok_or(StatusCode::BAD_REQUEST)?;
            if account.pubkey != recipient_pub
                || account
                    .xwing_pubkey
                    .as_deref()
                    .is_none_or(|key| kid_from_xwing_pubkey(key) != account.kid)
            {
                return Err(StatusCode::BAD_REQUEST);
            }
        } else {
            return Err(StatusCode::BAD_REQUEST);
        }
    } else if xwing_ciphertext.is_some() || header.recipient_pub.is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }

    header.ttl_seconds = match header.ttl_seconds {
        Some(ttl) if ttl > 0 => Some(ttl.min(state.config.max_ttl_seconds.max(1))),
        _ => return Err(StatusCode::BAD_REQUEST),
    };

    let estimated_size = u64::from(header.total_chunks) * CHUNK_SIZE as u64;
    if estimated_size > state.config.max_file_size {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }

    if password_mode {
        let _try_count = match header.try_count {
            Some(count) if count > 0 && count <= 100 => count,
            _ => return Err(StatusCode::BAD_REQUEST),
        };
    }

    let mut upload_token = [0u8; 32];
    getrandom::fill(&mut upload_token).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let upload_token_hash = sha256(&upload_token);

    let id_str = state
        .db
        .create_paste(
            &header,
            xchacha_nonce,
            xwing_ciphertext.as_deref(),
            blake3_integrity,
            &upload_token_hash,
        )
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    info!(id = %id_str, "paste initialized");

    Ok(encode(&InitPasteResponse {
        id: id_str,
        upload_token,
    }))
}

const MAX_MULTI_RECIPIENTS: usize = 64;

async fn init_paste_multi(state: &AppState, body: &[u8]) -> Result<Vec<u8>, StatusCode> {
    if body.len() < 8 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let request: CreatePasteMultiRequest =
        decode(&body[8..]).map_err(|_| StatusCode::BAD_REQUEST)?;
    if request.protocol_version != PROTOCOL_VERSION_ENCRYPTED_BUNDLE
        || request.cipher.nonce_len() != request.nonce.len()
        || (request.nonce.len() != 12 && request.nonce.len() != 24)
        || request.total_chunks == 0
        || request.recipients.is_empty()
        || request.recipients.len() > MAX_MULTI_RECIPIENTS
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let commitment_len = v2_commitment_ciphertext_len(6) as u64;
    let overhead = u64::from(request.total_chunks)
        .checked_mul(16)
        .and_then(|value| value.checked_add(commitment_len))
        .ok_or(StatusCode::BAD_REQUEST)?;
    if request.ciphertext_size < overhead {
        return Err(StatusCode::BAD_REQUEST);
    }
    let archive_len = request.ciphertext_size - overhead;
    let max_archive = u64::from(request.total_chunks)
        .checked_mul(CHUNK_SIZE as u64)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let min_archive = if request.total_chunks == 1 {
        0
    } else {
        (u64::from(request.total_chunks) - 1)
            .checked_mul(CHUNK_SIZE as u64)
            .and_then(|value| value.checked_add(1))
            .ok_or(StatusCode::BAD_REQUEST)?
    };
    if archive_len < min_archive || archive_len > max_archive {
        return Err(StatusCode::BAD_REQUEST);
    }
    let max_ciphertext = state
        .config
        .max_file_size
        .saturating_add(
            (state.config.max_file_size / CHUNK_SIZE as u64)
                .saturating_add(2)
                .saturating_mul(16),
        )
        .saturating_add(4096);
    if request.ciphertext_size > max_ciphertext {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if request.encrypted_metadata.is_empty()
        || request.encrypted_metadata.len() > MAX_ENCRYPTED_METADATA_LEN + 50
        || !request
            .encrypted_metadata
            .starts_with(ENCRYPTED_METADATA_MAGIC)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut seen = HashSet::new();
    for recipient in &request.recipients {
        if !seen.insert(recipient.recipient.recipient_kid) {
            return Err(StatusCode::BAD_REQUEST);
        }
        if recipient.xwing_ciphertext.len() != mitsuzo_core::XWING_CIPHERTEXT_SIZE
            || recipient.recipient.ephemeral_pub != [0u8; 32]
            || recipient.recipient.recipient_kid == [0u8; 32]
            || recipient.recipient.nonce == [0u8; 12]
            || recipient.recipient.sealed_cek == [0u8; 48]
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        let account = state
            .db
            .get_account_by_kid(&recipient.recipient.recipient_kid)
            .await
            .ok_or(StatusCode::BAD_REQUEST)?;
        if account.pubkey != recipient.recipient_pub
            || account
                .xwing_pubkey
                .as_deref()
                .is_none_or(|key| kid_from_xwing_pubkey(key) != account.kid)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let mut request = request;
    request.ttl_seconds = match request.ttl_seconds {
        Some(ttl) if ttl > 0 => Some(ttl.min(state.config.max_ttl_seconds.max(1))),
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    let mut upload_token = [0u8; 32];
    getrandom::fill(&mut upload_token).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let upload_token_hash = sha256(&upload_token);
    let id_str = state
        .db
        .create_paste_multi(&request, &upload_token_hash)
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    info!(
        id = %id_str,
        protocol = 2,
        recipients = request.recipients.len(),
        "multi-recipient encrypted bundle paste initialized"
    );
    Ok(encode(&InitPasteResponse {
        id: id_str,
        upload_token,
    }))
}

async fn init_encrypted_paste(
    state: &AppState,
    body: &[u8],
    capsule: bool,
) -> Result<Vec<u8>, StatusCode> {
    if body.len() < 8 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let request: CreatePasteV2Request = decode(&body[8..]).map_err(|_| StatusCode::BAD_REQUEST)?;
    let expected_version = if capsule {
        PROTOCOL_VERSION_CAPSULE
    } else {
        PROTOCOL_VERSION_ENCRYPTED_BUNDLE
    };
    if request.protocol_version != expected_version
        || request.cipher.nonce_len() != request.nonce.len()
        || (request.nonce.len() != 12 && request.nonce.len() != 24)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request.total_chunks == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let commitment_len = if capsule {
        CAPSULE_COMMITMENT_RECORD_LEN as u64
    } else {
        v2_commitment_ciphertext_len(6) as u64
    };
    let overhead = u64::from(request.total_chunks)
        .checked_mul(16)
        .and_then(|value| value.checked_add(commitment_len))
        .ok_or(StatusCode::BAD_REQUEST)?;
    if request.ciphertext_size < overhead {
        return Err(StatusCode::BAD_REQUEST);
    }
    let archive_len = request.ciphertext_size - overhead;
    let max_archive = u64::from(request.total_chunks)
        .checked_mul(CHUNK_SIZE as u64)
        .ok_or(StatusCode::BAD_REQUEST)?;
    let min_archive = if request.total_chunks == 1 {
        0
    } else {
        (u64::from(request.total_chunks) - 1)
            .checked_mul(CHUNK_SIZE as u64)
            .and_then(|value| value.checked_add(1))
            .ok_or(StatusCode::BAD_REQUEST)?
    };
    if archive_len < min_archive || archive_len > max_archive {
        return Err(StatusCode::BAD_REQUEST);
    }
    let max_ciphertext = state
        .config
        .max_file_size
        .saturating_add(
            (state.config.max_file_size / CHUNK_SIZE as u64)
                .saturating_add(2)
                .saturating_mul(16),
        )
        .saturating_add(4096);
    if request.ciphertext_size > max_ciphertext {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    if request.encrypted_metadata.is_empty()
        || request.encrypted_metadata.len() > MAX_ENCRYPTED_METADATA_LEN + 50
        || !request
            .encrypted_metadata
            .starts_with(ENCRYPTED_METADATA_MAGIC)
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let recipient_mode = request.recipient.is_some();
    let password_mode = match (&request.salt, &request.password_hash, &request.key) {
        (Some(_), Some(_), Some(_)) => true,
        (None, None, None) => false,
        _ => return Err(StatusCode::BAD_REQUEST),
    };
    if recipient_mode == password_mode {
        return Err(StatusCode::BAD_REQUEST);
    }
    if recipient_mode {
        let Some(recipient_pub) = request.recipient_pub else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let Some(recipient) = &request.recipient else {
            return Err(StatusCode::BAD_REQUEST);
        };
        let Some(ciphertext) = request.xwing_ciphertext.as_ref() else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if ciphertext.len() != mitsuzo_core::XWING_CIPHERTEXT_SIZE {
            return Err(StatusCode::BAD_REQUEST);
        }
        let account = state
            .db
            .get_account_by_kid(&recipient.recipient_kid)
            .await
            .ok_or(StatusCode::BAD_REQUEST)?;
        if account.pubkey != recipient_pub
            || account
                .xwing_pubkey
                .as_deref()
                .is_none_or(|key| kid_from_xwing_pubkey(key) != account.kid)
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    } else {
        if request.xwing_ciphertext.is_some() || request.recipient_pub.is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
        match request.try_count {
            Some(count) if count > 0 && count <= 100 => {}
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }

    let mut request = request;
    request.ttl_seconds = match request.ttl_seconds {
        Some(ttl) if ttl > 0 => Some(ttl.min(state.config.max_ttl_seconds.max(1))),
        _ => return Err(StatusCode::BAD_REQUEST),
    };

    let mut upload_token = [0u8; 32];
    getrandom::fill(&mut upload_token).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let upload_token_hash = sha256(&upload_token);
    let id_str = if capsule {
        state
            .db
            .create_paste_capsule_v3(&request, &upload_token_hash)
            .await
    } else {
        state.db.create_paste_v2(&request, &upload_token_hash).await
    }
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let protocol = if capsule { 3 } else { 2 };
    info!(id = %id_str, protocol, "encrypted bundle paste initialized");
    Ok(encode(&InitPasteResponse {
        id: id_str,
        upload_token,
    }))
}

pub async fn upload_chunk(
    State(state): State<AppState>,
    Path((id, chunk_index)): Path<(String, u32)>,
    client_ip: ClientIp,
    headers: HeaderMap,
    body: Body,
) -> Result<(), StatusCode> {
    validate_id(&id)?;
    let ip = client_ip.0;
    if !state
        .limiter
        .check(&format!("upload:{}", ip), 180, 60)
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .ok_or(StatusCode::NOT_FOUND)?;
    // Authenticate and validate metadata/limits before touching the body.
    verify_upload_token(&paste, &headers).await?;
    if !crate::db::can_append(&paste) {
        return Err(StatusCode::CONFLICT);
    }
    let max_len = max_cipher_len_for_paste(&paste).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let offset = u64::from(chunk_index) * UPLOAD_CHUNK_SIZE as u64;
    if offset >= max_len {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let max_body = max_len.saturating_sub(offset).min(UPLOAD_CHUNK_SIZE as u64);
    if let Some(content_length) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
        && (content_length == 0 || content_length > max_body)
    {
        return Err(if content_length == 0 {
            StatusCode::BAD_REQUEST
        } else {
            StatusCode::PAYLOAD_TOO_LARGE
        });
    }
    let body = axum::body::to_bytes(body, UPLOAD_CHUNK_SIZE)
        .await
        .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
    if body.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if body.len() as u64 > max_body {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    match state.db.append_chunk(&paste.uid, chunk_index, &body).await {
        Ok(()) => Ok(()),
        Err(crate::db::AppendChunkError::NotFound) => Err(StatusCode::NOT_FOUND),
        Err(crate::db::AppendChunkError::NotUploading) => Err(StatusCode::CONFLICT),
        Err(crate::db::AppendChunkError::Conflict) => Err(StatusCode::CONFLICT),
        Err(crate::db::AppendChunkError::PayloadTooLarge) => Err(StatusCode::PAYLOAD_TOO_LARGE),
        Err(crate::db::AppendChunkError::Storage) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

pub async fn get_chunk_info(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(id): Path<String>,
) -> Result<Vec<u8>, StatusCode> {
    validate_id(&id)?;
    if !state
        .limiter
        .check(&format!("chunks:{}", client_ip.0), 60, 60)
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .ok_or(StatusCode::NOT_FOUND)?;
    let received = state.db.get_received_chunks(&paste.uid).await;
    Ok(encode(&ChunkInfoResponse { received }))
}

pub async fn complete_paste(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    validate_id(&id)?;
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .ok_or(StatusCode::NOT_FOUND)?;
    verify_upload_token(&paste, &headers).await?;
    match state
        .db
        .finalize_paste(&paste.uid)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    {
        crate::db::FinalizeOutcome::Finalized => {
            info!(id = %id, "paste completed");
            Ok(StatusCode::OK)
        }
        crate::db::FinalizeOutcome::Incomplete => Err(StatusCode::CONFLICT),
        crate::db::FinalizeOutcome::NotFound => Err(StatusCode::NOT_FOUND),
    }
}

/// Delete an in-progress paste when its creator cancels the upload. The
/// creator must present the per-paste upload token.
pub async fn cancel_paste(
    State(state): State<AppState>,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<StatusCode, StatusCode> {
    validate_id(&id)?;
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .ok_or(StatusCode::NOT_FOUND)?;
    verify_upload_token(&paste, &headers).await?;
    match state
        .db
        .cancel_upload(&paste.uid)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    {
        crate::db::DeleteUploadOutcome::Deleted => Ok(StatusCode::NO_CONTENT),
        crate::db::DeleteUploadOutcome::NotUploading => Err(StatusCode::CONFLICT),
        crate::db::DeleteUploadOutcome::NotFound => Err(StatusCode::NOT_FOUND),
    }
}

pub async fn get_salt(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(id): Path<String>,
) -> Result<Vec<u8>, StatusCode> {
    if !state
        .limiter
        .check(&format!("salt:{}", client_ip.0), 30, 60)
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    validate_id(&id)?;
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .filter(crate::db::is_downloadable)
        .ok_or(StatusCode::NOT_FOUND)?;
    if paste.recipient_pub.is_some() {
        if state.db.has_multi_recipients(&paste.uid).await {
            return Ok(encode(&GetSaltResponse {
                mode: PasteAuthMode::Recipient,
                salt: None,
                recipient: None,
            }));
        }
        let kid: [u8; 32] = paste
            .recipient_kid
            .as_deref()
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut kid_prefix = [0; 20];
        kid_prefix.copy_from_slice(&kid[..20]);
        return Ok(encode(&GetSaltResponse {
            mode: PasteAuthMode::Recipient,
            salt: None,
            recipient: Some(PasteRecipientInfo {
                kid,
                kid_prefix,
                name: None,
            }),
        }));
    }

    let salt = state
        .db
        .get_salt(&paste.uid)
        .await
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(encode(&GetSaltResponse {
        mode: PasteAuthMode::Password,
        salt: Some(salt),
        recipient: None,
    }))
}

fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub(crate) async fn get_paste(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response<Body>, ApiError> {
    validate_id(&id)?;
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .filter(crate::db::is_downloadable)
        .ok_or(ApiError::Status(StatusCode::NOT_FOUND))?;
    if paste.version.is_encrypted_bundle() {
        return Err(ApiError::Status(StatusCode::NOT_FOUND));
    }
    let password_hash = authenticate_password(&state, &paste, &headers, &client_ip.0).await?;
    let nonce = state
        .db
        .get_nonce(&paste.uid)
        .await
        .ok_or(StatusCode::NOT_FOUND)?;
    let content = state
        .db
        .open_finalized_content(&paste.uid, Some(sha256(&password_hash)))
        .await?;
    let meta = crate::db::meta_from_model(&paste).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;

    let content_len = content.len as usize;
    let content_len_for_size = content_len
        .checked_sub(if meta.blake3_integrity {
            mitsuzo_types::BLAKE3_COMMITMENT_CIPHERTEXT_LEN
        } else {
            0
        })
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let total_size = get_plaintext_size(meta.total_chunks, content_len_for_size)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)? as u64;
    state.db.increment_success().await;

    let xchacha_nonce: Option<[u8; 24]> = if nonce.len() == 24 {
        Some(
            nonce
                .as_slice()
                .try_into()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        )
    } else {
        None
    };
    let nonce_arr: [u8; 12] = nonce
        .get(..12)
        .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
        .try_into()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if nonce.len() != 12 && xchacha_nonce.is_none() {
        return Err(StatusCode::INTERNAL_SERVER_ERROR.into());
    }
    let (try_count, ttl) = remaining_from_model(&paste);

    let header = GetPasteHeader {
        id: paste.id,
        nonce: nonce_arr,
        data_type: meta.data_type,
        filename: meta.filename,
        content_type: meta.content_type,
        total_size,
        total_chunks: meta.total_chunks,
        allow_download: meta.allow_download,
        key: content.key,
        try_count,
        ttl,
        burn_after_read: meta.burn_after_read,
        recipient: None,
    };

    let head = if meta.blake3_integrity {
        header.encode_blake3_frame(None, xchacha_nonce)
    } else {
        match xchacha_nonce {
            Some(nonce) => header.encode_xchacha_frame(&nonce),
            None => header.encode_frame(),
        }
    };

    let head_stream = stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(head)) });
    let file_stream = stream::unfold(content.file.take(content.len), |mut f| async {
        let mut buf = vec![0u8; 65536];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<_, std::io::Error>(Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });

    Ok(Response::new(Body::from_stream(
        head_stream.chain(file_stream),
    )))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Decode a hex account id, accepting an optional `0x` prefix and either the
/// full 32-byte hash or the 20-byte display prefix.
fn kid_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn parse_kid_hex(s: &str) -> Result<Vec<u8>, ()> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    if s.is_empty() || !s.len().is_multiple_of(2) || (s.len() != 40 && s.len() != 64) {
        return Err(());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16))
        .collect::<Result<Vec<u8>, _>>()
        .map_err(|_| ())
}

/// Resolve a verified account record from a URL kid (full hash or display prefix).
async fn resolve_account(
    db: &crate::db::DataStore,
    kid_str: &str,
) -> Result<Option<AccountRecord>, StatusCode> {
    let kid = parse_kid_hex(kid_str).map_err(|_| StatusCode::BAD_REQUEST)?;
    match kid.len() {
        32 => {
            let mut full = [0u8; 32];
            full.copy_from_slice(&kid);
            Ok(db.get_account_by_kid(&full).await)
        }
        20 => {
            let mut prefix = [0u8; 20];
            prefix.copy_from_slice(&kid);
            Ok(db.get_account_by_prefix(&prefix).await)
        }
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

/// Resolve an account for challenge issuance, including pending registrations.
async fn resolve_account_any(
    db: &crate::db::DataStore,
    kid_str: &str,
) -> Result<Option<(AccountRecord, i64)>, StatusCode> {
    let kid = parse_kid_hex(kid_str).map_err(|_| StatusCode::BAD_REQUEST)?;
    match kid.len() {
        32 => {
            let mut full = [0u8; 32];
            full.copy_from_slice(&kid);
            Ok(db.get_account_by_kid_unverified(&full).await)
        }
        20 => {
            let mut prefix = [0u8; 20];
            prefix.copy_from_slice(&kid);
            Ok(db.get_account_by_prefix_unverified(&prefix).await)
        }
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

fn account_profile(record: &AccountRecord) -> AccountProfileResponse {
    let mut kid_prefix = [0u8; 20];
    kid_prefix.copy_from_slice(&record.kid[..20]);
    AccountProfileResponse {
        kid: record.kid,
        kid_prefix,
        pubkey: record.pubkey,
        name: record.name.clone(),
    }
}

/// Generate and store a single-use challenge sealed to a recipient public
/// key, returning the encoded `RecipientAuthChallenge`. The ephemeral
/// keypair + expected response are held in memory keyed by `key`.
async fn make_recipient_challenge(
    state: &AppState,
    key: String,
    recipient_pub: &[u8; 32],
) -> Result<Vec<u8>, StatusCode> {
    let (eph_priv, eph_pub) =
        generate_x25519_keypair().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (nonce, sealed) = seal_challenge(&eph_priv, recipient_pub, &secret)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !state.challenges.insert(key, eph_priv, secret).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    Ok(encode(&RecipientAuthChallenge {
        challenge: ChallengeResponse {
            ephemeral_pub: eph_pub,
            nonce,
            sealed,
        },
    }))
}

/// Issue a fresh 401 challenge sealed to a recipient public key and return it
/// as the response body. Single-use: `verify_and_consume` removes it.
async fn issue_recipient_challenge(
    state: &AppState,
    key: String,
    recipient_pub: &[u8; 32],
) -> Result<Response<Body>, ApiError> {
    let body = make_recipient_challenge(state, key, recipient_pub)
        .await
        .map_err(ApiError::Status)?;
    Ok((StatusCode::UNAUTHORIZED, Bytes::from(body)).into_response())
}

/// Issue a single-use challenge for a recipient-mode paste so the client can
/// solve it and present `X-Account-Proof` directly on the next `/data`
/// request — no unauthenticated probe round needed.
pub async fn get_paste_challenge(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Vec<u8>, StatusCode> {
    if !state
        .limiter
        .check(&format!("challenge:{}", client_ip.0), 20, 60)
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    validate_id(&id)?;
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .filter(crate::db::is_downloadable)
        .ok_or(StatusCode::NOT_FOUND)?;
    let meta = crate::db::meta_from_model(&paste).ok_or(StatusCode::INTERNAL_SERVER_ERROR)?;
    let Some(recipient_pub) = meta.recipient_pub else {
        return Err(StatusCode::NOT_FOUND);
    };
    if state.db.has_multi_recipients(&paste.uid).await {
        let kid_raw = headers
            .get("x-account-kid")
            .and_then(|value| value.to_str().ok())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let kid_bytes = parse_kid_hex(kid_raw).map_err(|_| StatusCode::BAD_REQUEST)?;
        let record = state
            .db
            .get_multi_recipient(&paste.uid, &kid_bytes)
            .await
            .ok_or(StatusCode::NOT_FOUND)?;
        let key = format!(
            "paste:{}:{}",
            paste.uid,
            kid_hex(&record.envelope.recipient_kid)
        );
        return make_recipient_challenge(&state, key, &record.recipient_pub).await;
    }
    make_recipient_challenge(&state, format!("paste:{}", paste.uid), &recipient_pub).await
}

/// Parse an `X-Account-Proof: <kid>:<b64-response>` header into `(kid,
/// response)`. A missing header is `UNAUTHORIZED`; a malformed value is
/// `BAD_REQUEST`.
fn parse_account_proof(headers: &HeaderMap) -> Result<(Vec<u8>, Vec<u8>), StatusCode> {
    let proof = headers
        .get("X-Account-Proof")
        .and_then(|v| v.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    let (kid_str, resp_b64) = proof.split_once(':').ok_or(StatusCode::BAD_REQUEST)?;
    let kid = parse_kid_hex(kid_str).map_err(|_| StatusCode::BAD_REQUEST)?;
    let response = general_purpose::STANDARD
        .decode(resp_b64)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok((kid, response))
}

/// Whether a presented proof kid (full 32-byte hash or 20-byte display prefix)
/// matches the expected account kid.
fn kid_matches(expected: &[u8], provided: &[u8]) -> bool {
    match provided.len() {
        20 => expected.len() >= 20 && &expected[..20] == provided,
        32 => expected.len() == 32 && expected == provided,
        _ => false,
    }
}

/// Verify the `X-Account-Proof: <kid>:<b64-response>` header against the
/// paste's stored recipient. Single-use challenge is consumed on success.
/// Returns the matched recipient envelope and X-Wing ciphertext for
/// multi-recipient pastes.
fn proof_query_kid(
    headers: &HeaderMap,
    proof: Option<&(Vec<u8>, Vec<u8>)>,
) -> Result<Option<Vec<u8>>, StatusCode> {
    if let Some((kid, _)) = proof {
        return Ok(Some(kid.clone()));
    }
    match headers
        .get("x-account-kid")
        .and_then(|value| value.to_str().ok())
    {
        Some(value) => parse_kid_hex(value)
            .map(Some)
            .map_err(|_| StatusCode::BAD_REQUEST),
        None => Ok(None),
    }
}

pub(crate) async fn get_paste_data(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(id): Path<String>,
    headers: HeaderMap,
) -> Result<Response<Body>, ApiError> {
    validate_id(&id)?;
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .filter(crate::db::is_downloadable)
        .ok_or(ApiError::Status(StatusCode::NOT_FOUND))?;
    let meta = crate::db::meta_from_model(&paste)
        .ok_or(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?;

    let range = headers
        .get(header::RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_range);
    let mut issue_grant = false;
    let mut recipient_envelope: Option<RecipientEnvelope> = None;
    let mut recipient_xwing_ciphertext: Option<Vec<u8>> = None;
    let password_binding = if meta.recipient_pub.is_some() {
        let mut authenticated = false;
        if state.db.has_multi_recipients(&paste.uid).await {
            let proof = match parse_account_proof(&headers) {
                Ok(parsed) => Some(parsed),
                Err(StatusCode::UNAUTHORIZED) => None,
                Err(status) => return Err(ApiError::Status(status)),
            };
            let query_kid = proof_query_kid(&headers, proof.as_ref())?
                .ok_or(ApiError::Status(StatusCode::UNAUTHORIZED))?;
            let record = state
                .db
                .get_multi_recipient(&paste.uid, &query_kid)
                .await
                .ok_or(ApiError::Status(StatusCode::UNAUTHORIZED))?;
            let key = format!(
                "paste:{}:{}",
                paste.uid,
                kid_hex(&record.envelope.recipient_kid)
            );
            if let Some((proof_kid, response)) = proof.as_ref() {
                authenticated = kid_matches(&record.envelope.recipient_kid, proof_kid)
                    && state.challenges.verify_and_consume(&key, response).await;
            }
            if !authenticated {
                return issue_recipient_challenge(&state, key, &record.recipient_pub).await;
            }
            recipient_envelope = Some(record.envelope);
            recipient_xwing_ciphertext = Some(record.xwing_ciphertext);
        } else {
            let recipient_kid = meta
                .recipient_kid
                .ok_or(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?;
            let proof = match parse_account_proof(&headers) {
                Ok(parsed) => Some(parsed),
                Err(StatusCode::UNAUTHORIZED) => None,
                Err(status) => return Err(ApiError::Status(status)),
            };
            if let Some((kid_bytes, response)) = proof
                && kid_matches(&recipient_kid, &kid_bytes)
                && state
                    .challenges
                    .verify_and_consume(&format!("paste:{}", paste.uid), &response)
                    .await
            {
                authenticated = true;
            }
            if !authenticated {
                let recipient_pub = meta
                    .recipient_pub
                    .ok_or(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?;
                return issue_recipient_challenge(
                    &state,
                    format!("paste:{}", paste.uid),
                    &recipient_pub,
                )
                .await;
            }
            recipient_envelope = Some(
                state
                    .db
                    .get_recipient_envelope(&paste.uid)
                    .await
                    .ok_or(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?,
            );
            recipient_xwing_ciphertext = state.db.get_xwing_ciphertext(&paste.uid).await;
        }
        None
    } else if let Some(token) = headers.get(mitsuzo_types::DOWNLOAD_TOKEN_HEADER) {
        if range.is_none() {
            return Err(ApiError::Status(StatusCode::BAD_REQUEST));
        }
        let token = token.to_str().map_err(|_| StatusCode::UNAUTHORIZED)?;
        Some(
            state
                .downloads
                .password_binding(&paste.uid, token)
                .await
                .ok_or(StatusCode::UNAUTHORIZED)?,
        )
    } else {
        issue_grant = true;
        Some(sha256(
            &authenticate_password(&state, &paste, &headers, &client_ip.0).await?,
        ))
    };

    let nonce = state
        .db
        .get_nonce(&paste.uid)
        .await
        .ok_or(ApiError::Status(StatusCode::NOT_FOUND))?;
    let content = state
        .db
        .open_finalized_content(&paste.uid, password_binding)
        .await?;
    let file_len = content.len;
    let file = content.file;
    state.db.increment_success().await;
    let (try_count, ttl) = remaining_from_model(&paste);
    let xwing_ciphertext = recipient_xwing_ciphertext;

    let frame = if paste.version.is_encrypted_bundle() {
        let cipher = paste
            .version
            .cipher_suite()
            .ok_or(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?;
        if nonce.len() != cipher.nonce_len() {
            return Err(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR));
        }
        let encrypted_metadata = meta
            .encrypted_metadata
            .clone()
            .ok_or(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?;
        let capsule = paste.version.is_capsule_paste();
        let frame_header = GetPasteV2Header {
            protocol_version: if capsule {
                PROTOCOL_VERSION_CAPSULE
            } else {
                PROTOCOL_VERSION_ENCRYPTED_BUNDLE
            },
            id: paste.id.clone(),
            cipher,
            nonce,
            total_chunks: meta.total_chunks,
            ciphertext_size: file_len,
            allow_download: meta.allow_download,
            key: content.key,
            try_count,
            ttl,
            burn_after_read: meta.burn_after_read,
            recipient: recipient_envelope,
            xwing_ciphertext,
            encrypted_metadata,
        };
        if capsule {
            frame_header.encode_capsule_frame()
        } else {
            frame_header.encode_v2_frame()
        }
    } else {
        let xchacha_nonce: Option<[u8; 24]> = if nonce.len() == 24 {
            Some(
                nonce
                    .as_slice()
                    .try_into()
                    .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?,
            )
        } else {
            None
        };
        let nonce_arr: [u8; 12] = nonce
            .get(..12)
            .ok_or(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?
            .try_into()
            .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?;
        if nonce.len() != 12 && xchacha_nonce.is_none() {
            return Err(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR));
        }
        let frame_header = GetPasteHeader {
            id: paste.id.clone(),
            nonce: nonce_arr,
            data_type: meta.data_type.clone(),
            filename: meta.filename.clone(),
            content_type: meta.content_type.clone(),
            total_size: get_plaintext_size(
                meta.total_chunks,
                (file_len as usize)
                    .checked_sub(if meta.blake3_integrity {
                        mitsuzo_types::BLAKE3_COMMITMENT_CIPHERTEXT_LEN
                    } else {
                        0
                    })
                    .ok_or(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?,
            )
            .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))?
                as u64,
            total_chunks: meta.total_chunks,
            allow_download: meta.allow_download,
            key: content.key,
            try_count,
            ttl,
            burn_after_read: meta.burn_after_read,
            recipient: recipient_envelope,
        };
        if meta.blake3_integrity {
            frame_header.encode_blake3_frame(xwing_ciphertext, xchacha_nonce)
        } else if let Some(kem_ciphertext) = xwing_ciphertext {
            frame_header.encode_xwing_frame(kem_ciphertext, xchacha_nonce)
        } else {
            match xchacha_nonce {
                Some(nonce) => frame_header.encode_xchacha_frame(&nonce),
                None => frame_header.encode_frame(),
            }
        }
    };
    let frame_len = frame.len() as u64;

    if let Some((start, end)) = range {
        if file_len == 0 || start >= file_len {
            return Err(ApiError::Status(StatusCode::RANGE_NOT_SATISFIABLE));
        }
        let end = end.min(file_len - 1);
        if start > end {
            return Err(ApiError::Status(StatusCode::RANGE_NOT_SATISFIABLE));
        }
        let len = end - start + 1;

        let file_stream =
            stream::unfold((file, start, false), move |(mut f, pos, done)| async move {
                if done {
                    return None;
                }
                let mut buf = vec![0u8; 65536];
                let to_read = std::cmp::min(buf.len() as u64, (end + 1) - pos) as usize;
                if to_read == 0 {
                    return None;
                }
                buf.truncate(to_read);
                use tokio::io::AsyncSeekExt;
                let _ = f.seek(std::io::SeekFrom::Start(pos)).await;
                use tokio::io::AsyncReadExt;
                match f.read(&mut buf).await {
                    Ok(0) | Err(_) => None,
                    Ok(n) => {
                        buf.truncate(n);
                        let next_pos = pos + n as u64;
                        Some((
                            Ok::<_, std::io::Error>(Bytes::from(buf)),
                            (f, next_pos, next_pos > end),
                        ))
                    }
                }
            });

        let frame_stream = stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(frame)) });
        let mut response = Response::builder()
            .status(StatusCode::PARTIAL_CONTENT)
            .header(header::ACCEPT_RANGES, "bytes")
            .header(
                header::CONTENT_RANGE,
                format!("bytes {}-{}/{}", start, end, file_len),
            )
            .header(header::CONTENT_LENGTH, (frame_len + len).to_string());
        if issue_grant
            && let Some(binding) = password_binding
            && let Some(token) = state.downloads.issue(&paste.uid, binding).await
        {
            response = response
                .header(mitsuzo_types::DOWNLOAD_TOKEN_HEADER, token)
                .header(header::CACHE_CONTROL, "no-store");
        }
        return response
            .body(Body::from_stream(frame_stream.chain(file_stream)))
            .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR));
    }

    let file_stream = stream::unfold(file.take(file_len), |mut f| async {
        let mut buf = vec![0u8; 65536];
        match f.read(&mut buf).await {
            Ok(0) => None,
            Ok(n) => {
                buf.truncate(n);
                Some((Ok::<_, std::io::Error>(Bytes::from(buf)), f))
            }
            Err(e) => Some((Err(e), f)),
        }
    });

    let frame_stream = stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(frame)) });
    Response::builder()
        .header(header::ACCEPT_RANGES, "bytes")
        .header(header::CONTENT_LENGTH, (frame_len + file_len).to_string())
        .body(Body::from_stream(frame_stream.chain(file_stream)))
        .map_err(|_| ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR))
}

pub(crate) async fn change_password(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<(), ApiError> {
    validate_id(&id)?;
    let ip = client_ip.0;
    if !state.limiter.check(&format!("passwd:{}", ip), 5, 60).await {
        return Err(ApiError::Status(StatusCode::TOO_MANY_REQUESTS));
    }
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .filter(crate::db::is_downloadable)
        .ok_or(ApiError::Status(StatusCode::NOT_FOUND))?;
    if paste.recipient_pub.is_some() || paste.try_count <= 0 {
        return Err(ApiError::Status(StatusCode::NOT_FOUND));
    }

    let old_hash = authenticate_password(&state, &paste, &headers, &ip).await?;
    let request: ChangePasswordRequest = decode(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    match state
        .db
        .change_password(
            &paste.uid,
            &old_hash,
            &request.salt,
            &request.password_hash,
            &request.key,
        )
        .await
    {
        Ok(crate::db::ChangePasswordOutcome::Updated) => {
            info!(id = %id, "paste password changed");
            Ok(())
        }
        Ok(crate::db::ChangePasswordOutcome::Stale) => Err(ApiError::Status(StatusCode::CONFLICT)),
        Ok(crate::db::ChangePasswordOutcome::NotFound) => {
            Err(ApiError::Status(StatusCode::NOT_FOUND))
        }
        Err(_) => Err(ApiError::Status(StatusCode::INTERNAL_SERVER_ERROR)),
    }
}

fn parse_range(header: &str) -> Option<(u64, u64)> {
    let header = header.strip_prefix("bytes=")?;
    let (start_str, end_str) = header.split_once('-')?;
    let start: u64 = start_str.parse().ok()?;
    let end: u64 = if end_str.is_empty() {
        u64::MAX
    } else {
        end_str.parse().ok()?
    };
    Some((start, end))
}

pub async fn burn_paste(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<(), StatusCode> {
    validate_id(&id)?;
    let ip = client_ip.0;
    if !state.limiter.check(&format!("burn:{}", ip), 5, 60).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let paste = state
        .db
        .resolve_paste(&id)
        .await
        .ok_or(StatusCode::NOT_FOUND)?;
    if !crate::db::is_downloadable(&paste) {
        return Err(StatusCode::CONFLICT);
    }
    if !paste.burn_after_read
        || paste.burn_receipt_hash.len() != 32
        || paste.burn_receipt_hash.iter().all(|byte| *byte == 0)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !constant_time_eq(&body, &paste.burn_receipt_hash) {
        return Err(StatusCode::UNAUTHORIZED);
    }
    match state
        .db
        .burn_paste(&paste.uid)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    {
        crate::db::BurnOutcome::Burned => {
            info!(id = %id, "paste burned after read");
            Ok(())
        }
        crate::db::BurnOutcome::AlreadyGone => Err(StatusCode::GONE),
        crate::db::BurnOutcome::NotFound => Err(StatusCode::NOT_FOUND),
    }
}

/// Liveness probe: the process is up and serving.
pub async fn healthz() -> StatusCode {
    StatusCode::OK
}

/// Readiness probe: the process can reach its storage.
pub async fn readyz(State(state): State<AppState>) -> StatusCode {
    if state.db.is_healthy().await {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    }
}

pub async fn get_stats(State(state): State<AppState>) -> Result<Vec<u8>, StatusCode> {
    Ok(encode(&GetStatsResponse {
        pastes_all_time: state.db.get_pastes_all_time().await,
        pastes_daily: state.db.get_pastes_daily().await,
        requests_success_all_time: state.db.get_success_all_time().await,
        requests_success_daily: state.db.get_success_daily().await,
        requests_fail_all_time: state.db.get_fail_all_time().await,
        requests_fail_daily: state.db.get_fail_daily().await,
        demo_mode: state.config.demo_mode,
        max_ttl_seconds: state.config.max_ttl_seconds,
        max_file_size: state.config.max_file_size,
    }))
}

/// Register an X-Wing account. It stays pending (hidden from public lookup and
/// recipient sends) until `POST /account/{kid}/xwing` proves possession of both
/// the X25519 authentication key and the X-Wing private key.
pub async fn register_account(
    State(state): State<AppState>,
    client_ip: ClientIp,
    body: Bytes,
) -> Result<(StatusCode, Vec<u8>), StatusCode> {
    let ip = client_ip.0;
    if !state.limiter.check(&format!("acct:{}", ip), 10, 60).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }

    let request: RegisterAccountRequest = decode(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if request.name.is_empty()
        || request.name.len() > 64
        || request.name.chars().any(|c| c.is_control())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request.pubkey == [0u8; 32] {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request.xwing_pubkey.len() != XWING_PUBLIC_KEY_SIZE
        || XWingKeyEncapsulation::validate_public_key(&request.xwing_pubkey).is_err()
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let computed_kid = kid_from_xwing_pubkey(&request.xwing_pubkey);
    if !constant_time_eq(&computed_kid, &request.kid) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let created_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let record = AccountRecord {
        kid: request.kid,
        pubkey: request.pubkey,
        name: request.name,
        created_at,
        xwing_pubkey: Some(request.xwing_pubkey),
    };
    match state
        .db
        .register_pending_account(&record)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    {
        crate::db::RegistrationOutcome::Pending(record) => {
            Ok((StatusCode::ACCEPTED, encode(&account_profile(&record))))
        }
        crate::db::RegistrationOutcome::Existing(existing) => {
            Ok((StatusCode::OK, encode(&account_profile(&existing))))
        }
        crate::db::RegistrationOutcome::Conflict => Err(StatusCode::CONFLICT),
    }
}

/// Public account profile. Accepts the full 32-byte kid or the 20-byte prefix.
pub async fn get_account(
    State(state): State<AppState>,
    Path(kid_str): Path<String>,
) -> Result<Vec<u8>, StatusCode> {
    let Some(record) = resolve_account(&state.db, &kid_str).await? else {
        return Err(StatusCode::NOT_FOUND);
    };
    Ok(encode(&account_profile(&record)))
}

/// Public X-Wing key used by senders to encapsulate a shared secret for this account.
pub async fn get_account_xwing_key(
    State(state): State<AppState>,
    Path(kid_str): Path<String>,
) -> Result<Vec<u8>, StatusCode> {
    let Some(record) = resolve_account(&state.db, &kid_str).await? else {
        return Err(StatusCode::NOT_FOUND);
    };
    let public_key = record.xwing_pubkey.ok_or(StatusCode::NOT_FOUND)?;
    if kid_from_xwing_pubkey(&public_key) != record.kid {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(encode(&AccountXWingKeyResponse { public_key }))
}

/// Legacy confirmation is available for existing verified accounts.
pub async fn confirm_account_xwing_key(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(kid_str): Path<String>,
    body: Bytes,
) -> Result<Vec<u8>, StatusCode> {
    if !state
        .limiter
        .check(&format!("xwing:{}", client_ip.0), 20, 60)
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let record = resolve_account(&state.db, &kid_str)
        .await?
        .ok_or(StatusCode::NOT_FOUND)?;
    let request: AccountXWingKeyRequest = decode(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if record.xwing_pubkey.as_deref() != Some(&request.public_key)
        || kid_from_xwing_pubkey(&request.public_key) != record.kid
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !state
        .challenges
        .verify_and_consume(
            &format!("acct:{}", to_hex(&record.kid)),
            &request.challenge_response,
        )
        .await
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    Ok(encode(&AccountXWingKeyResponse {
        public_key: request.public_key,
    }))
}

fn registration_challenge_key(kid: &[u8; 32], revision: i64) -> String {
    format!("acct-registration:{}:{revision}", to_hex(kid))
}

/// Complete registration within the same key revision that issued the proof.
pub async fn verify_account_registration(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(kid_str): Path<String>,
    body: Bytes,
) -> Result<Vec<u8>, StatusCode> {
    if !state
        .limiter
        .check(&format!("xwing:{}", client_ip.0), 20, 60)
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let (record, revision) = resolve_account_any(&state.db, &kid_str)
        .await?
        .ok_or(StatusCode::NOT_FOUND)?;
    let request: AccountRegistrationProof = decode(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if record.xwing_pubkey.as_deref() != Some(&request.public_key)
        || kid_from_xwing_pubkey(&request.public_key) != record.kid
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !state
        .challenges
        .verify_and_consume_with_xwing(
            &registration_challenge_key(&record.kid, revision),
            &request.challenge_response,
            &request.xwing_response,
        )
        .await
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !state
        .db
        .verify_account(&record.kid, &record.pubkey, &request.public_key, revision)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    {
        return Err(StatusCode::CONFLICT);
    }
    Ok(encode(&AccountXWingKeyResponse {
        public_key: request.public_key,
    }))
}

fn seal_account_challenge(
    public_key: &[u8; 32],
) -> Result<(ChallengeResponse, [u8; 32], [u8; 32]), StatusCode> {
    let (private, ephemeral_pub) =
        generate_x25519_keypair().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut secret = [0; 32];
    getrandom::fill(&mut secret).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (nonce, sealed) = seal_challenge(&private, public_key, &secret)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok((
        ChallengeResponse {
            ephemeral_pub,
            nonce,
            sealed,
        },
        private,
        secret,
    ))
}

pub async fn get_account_registration_challenge(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(kid_str): Path<String>,
) -> Result<Vec<u8>, StatusCode> {
    if !state
        .limiter
        .check(&format!("challenge:{}", client_ip.0), 30, 60)
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let (record, revision) = resolve_account_any(&state.db, &kid_str)
        .await?
        .ok_or(StatusCode::NOT_FOUND)?;
    let public_key = record
        .xwing_pubkey
        .as_deref()
        .ok_or(StatusCode::NOT_FOUND)?;
    if kid_from_xwing_pubkey(public_key) != record.kid {
        return Err(StatusCode::NOT_FOUND);
    }
    let (challenge, private, secret) = seal_account_challenge(&record.pubkey)?;
    let (expected, xwing_ciphertext) = XWingKeyEncapsulation::encapsulate(public_key)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !state
        .challenges
        .insert_with_xwing(
            registration_challenge_key(&record.kid, revision),
            private,
            secret,
            expected,
        )
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    Ok(encode(&AccountRegistrationChallenge {
        challenge,
        xwing_ciphertext,
    }))
}

/// Issue a single-use login challenge for a verified account.
pub async fn get_account_challenge(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(kid_str): Path<String>,
) -> Result<Vec<u8>, StatusCode> {
    if !state
        .limiter
        .check(&format!("challenge:{}", client_ip.0), 30, 60)
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let record = resolve_account(&state.db, &kid_str)
        .await?
        .ok_or(StatusCode::NOT_FOUND)?;
    let (challenge, private, secret) = seal_account_challenge(&record.pubkey)?;
    if !state
        .challenges
        .insert(format!("acct:{}", to_hex(&record.kid)), private, secret)
        .await
    {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    Ok(encode(&challenge))
}

/// Change the account display name. Proves ownership by solving the
/// challenge issued by `GET /api/account/{kid}/challenge`.
pub async fn change_account_name(
    State(state): State<AppState>,
    client_ip: ClientIp,
    Path(kid_str): Path<String>,
    body: Bytes,
) -> Result<Vec<u8>, StatusCode> {
    let ip = client_ip.0;
    if !state.limiter.check(&format!("name:{}", ip), 20, 60).await {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    let Some(record) = resolve_account(&state.db, &kid_str).await? else {
        return Err(StatusCode::NOT_FOUND);
    };
    let request: ChangeNameRequest = decode(&body).map_err(|_| StatusCode::BAD_REQUEST)?;
    if request.name.is_empty()
        || request.name.len() > 64
        || request.name.chars().any(|c| c.is_control())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let challenge_key = format!("acct:{}", to_hex(&record.kid));
    if !state
        .challenges
        .verify_and_consume(&challenge_key, &request.challenge_response)
        .await
    {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let Some(updated) = state
        .db
        .rename_account(&record.kid, &request.name)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
    else {
        return Err(StatusCode::NOT_FOUND);
    };
    info!(kid = %to_hex(&updated.kid), "account name changed");
    Ok(encode(&account_profile(&updated)))
}

/// List recipient-mode pastes addressed to this account. Proves ownership by
/// solving the challenge issued by `GET /api/account/{kid}/challenge` and
/// sending the recovered nonce in an `X-Account-Proof: <kid>:<b64>` header.
pub async fn get_account_inbox(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(kid_str): Path<String>,
) -> Result<Vec<u8>, StatusCode> {
    let Some(record) = resolve_account(&state.db, &kid_str).await? else {
        return Err(StatusCode::NOT_FOUND);
    };

    let (kid_bytes, response) = parse_account_proof(&headers)?;
    if !kid_matches(&record.kid, &kid_bytes) {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let challenge_key = format!("acct:{}", to_hex(&record.kid));
    if !state
        .challenges
        .verify_and_consume(&challenge_key, &response)
        .await
    {
        return Err(StatusCode::UNAUTHORIZED);
    }

    Ok(encode(&InboxResponse {
        pastes: state.db.list_recipient_pastes(&record.kid).await,
    }))
}

#[cfg(test)]
mod static_asset_tests {
    use super::*;

    #[test]
    fn static_paths_must_stay_within_public_root() {
        assert!(safe_static_path("index.html"));
        assert!(safe_static_path("assets/app.js"));
        for path in [
            "",
            ".",
            "/index.html",
            "../secret",
            "assets/../../secret",
            "assets/..",
            "assets\\app.js",
        ] {
            assert!(!safe_static_path(path), "path should be rejected: {path}");
        }
    }

    #[test]
    fn etags_are_strong_and_stable() {
        let first = etag(b"index");
        assert_eq!(first, etag(b"index"));
        assert_ne!(first, etag(b"other"));
        assert!(first.starts_with('"') && first.ends_with('"'));
        assert_eq!(first.len(), 66);
    }

    #[test]
    fn missing_static_file_is_not_found() {
        assert_eq!(
            read_static("definitely-missing-static-file").unwrap_err(),
            StatusCode::NOT_FOUND
        );
    }
}

#[cfg(test)]
mod security_handler_tests {
    use super::*;
    use axum::extract::ConnectInfo;
    use axum::http::{Method, Request};
    use mitsuzo_types::InitPasteResponse;
    use std::net::SocketAddr;
    use std::sync::atomic::Ordering;
    use tower::ServiceExt;

    fn password_header() -> CreatePasteHeader {
        CreatePasteHeader {
            nonce: [1; 12],
            salt: Some([9; 16]),
            password_hash: Some([7; 32]),
            key: Some(mitsuzo_types::KeyEnvelope {
                wrap_nonce: [2; 12],
                wrapped_key: [3; 48],
            }),
            try_count: Some(5),
            ttl_seconds: Some(3600),
            data_type: mitsuzo_types::DataType::Text,
            filename: None,
            content_type: None,
            total_chunks: 1,
            allow_download: true,
            burn_after_read: false,
            burn_receipt_hash: [4; 32],
            recipient: None,
            recipient_pub: None,
        }
    }

    fn request(
        method: Method,
        uri: &str,
        peer: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let mut req = builder.body(Body::from(body)).expect("request");
        req.extensions_mut().insert(ConnectInfo(
            format!("{peer}:12345").parse::<SocketAddr>().expect("peer"),
        ));
        req
    }

    async fn body_bytes(response: Response) -> Vec<u8> {
        axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("body")
            .to_vec()
    }

    #[tokio::test]
    async fn password_change_storage_failure_returns_500_and_keeps_old_password() {
        let dir =
            std::env::temp_dir().join(format!("mitsuzo-handler-pwd-fail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = crate::db::DataStore::open(&dir).await.expect("open");
        let config = crate::RuntimeConfig {
            demo_mode: false,
            max_ttl_seconds: 43200,
            max_file_size: 64 * 1024 * 1024,
            trust_proxy: false,
            allowed_origins: vec![],
        };
        let router = crate::routes::api_router(AppState::new(
            db,
            crate::rate_limit::RateLimiter::new(),
            config,
        ));
        let peer = "203.0.113.70";
        let init_response = router
            .clone()
            .oneshot(request(
                Method::POST,
                "/paste",
                peer,
                &[],
                encode(&password_header()),
            ))
            .await
            .expect("init");
        assert_eq!(init_response.status(), StatusCode::OK);
        let init: InitPasteResponse =
            bitcode::decode(&body_bytes(init_response).await).expect("init decode");
        let token = general_purpose::STANDARD.encode(init.upload_token);
        let upload = router
            .clone()
            .oneshot(request(
                Method::PUT,
                &format!("/paste/{}/chunk/0", init.id),
                peer,
                &[("x-upload-token", token.as_str())],
                vec![0u8; 32],
            ))
            .await
            .expect("upload");
        assert_eq!(upload.status(), StatusCode::OK);
        let complete = router
            .clone()
            .oneshot(request(
                Method::POST,
                &format!("/paste/{}/complete", init.id),
                peer,
                &[("x-upload-token", token.as_str())],
                vec![],
            ))
            .await
            .expect("complete");
        assert_eq!(complete.status(), StatusCode::OK);

        let old_hash = general_purpose::STANDARD.encode([7u8; 32]);
        let change_body = encode(&ChangePasswordRequest {
            salt: [11; 16],
            password_hash: [12; 32],
            key: mitsuzo_types::KeyEnvelope {
                wrap_nonce: [13; 12],
                wrapped_key: [14; 48],
            },
        });
        crate::db::FORCE_CREDENTIAL_UPDATE_FAILURE.store(true, Ordering::SeqCst);
        let change = router
            .clone()
            .oneshot(request(
                Method::POST,
                &format!("/paste/{}/password", init.id),
                peer,
                &[("x-password-hash", old_hash.as_str())],
                change_body,
            ))
            .await
            .expect("change");
        crate::db::FORCE_CREDENTIAL_UPDATE_FAILURE.store(false, Ordering::SeqCst);
        assert_eq!(change.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let fetch = router
            .oneshot(request(
                Method::GET,
                &format!("/paste/{}/data", init.id),
                peer,
                &[("x-password-hash", old_hash.as_str())],
                vec![],
            ))
            .await
            .expect("fetch");
        assert_eq!(fetch.status(), StatusCode::OK);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
